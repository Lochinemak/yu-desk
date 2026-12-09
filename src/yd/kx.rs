//! The key exchange that puts a rendezvous TCP connection under encryption.
//!
//! As soon as a client connects, the server offers a fresh X25519 key signed with its own
//! key, the one clients are configured with. A client that wants the connection encrypted
//! answers with its own fresh key and a symmetric key sealed for the offered one; from then
//! on every frame in both directions is sealed with that symmetric key. Clients that are
//! signed in refuse to send their access token until this has happened, and wait for the
//! offer before they send anything.
//!
//! This is the original scheme (version 0 in `hbb_common::tcp` of current clients), which
//! every client accepts.

use hbb_common::{
    bytes::Bytes,
    protobuf::Message as _,
    rendezvous_proto::{rendezvous_message, KeyExchange, RendezvousMessage},
    tcp::Encrypt,
};
use sodiumoxide::crypto::{box_, sign};

/// The server's half of an exchange that the client has not answered yet.
pub(crate) struct Offer {
    sk: box_::SecretKey,
}

impl Offer {
    /// Returns the pending exchange and the message that opens it.
    pub(crate) fn new(server_sk: &sign::SecretKey) -> Option<(Self, Bytes)> {
        let (pk, sk) = box_::gen_keypair();
        let mut msg = RendezvousMessage::new();
        msg.set_key_exchange(KeyExchange {
            keys: vec![sign::sign(&pk.0, server_sk).into()],
            ..Default::default()
        });
        let bytes = msg.write_to_bytes().ok()?;
        Some((Self { sk }, bytes.into()))
    }

    /// If `frame` is the client's answer, returns what opens the frames it sends from now
    /// on and what seals the ones sent to it. Anything else means the client goes on
    /// without encryption, and the frame is an ordinary message.
    pub(crate) fn accept(&self, frame: &[u8]) -> Option<(Encrypt, Encrypt)> {
        let msg = RendezvousMessage::parse_from_bytes(frame).ok()?;
        let Some(rendezvous_message::Union::KeyExchange(ex)) = msg.union else {
            return None;
        };
        if ex.keys.len() != 2 {
            return None;
        }
        let key = Encrypt::decode(&ex.keys[1], &ex.keys[0], &self.sk).ok()?;
        Some((Encrypt::new(key.clone()), Encrypt::new(key)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hbb_common::bytes::BytesMut;
    use sodiumoxide::crypto::secretbox;

    /// What a client does with the server's offer: checks the signature and answers with a
    /// sealed symmetric key. Returns the answer and the client's own cipher state.
    pub(crate) fn client_answer(offer: &[u8], server_pk: &sign::PublicKey) -> (Bytes, Encrypt) {
        let msg = RendezvousMessage::parse_from_bytes(offer).unwrap();
        let Some(rendezvous_message::Union::KeyExchange(ex)) = msg.union else {
            panic!("not a key exchange");
        };
        assert_eq!(ex.keys.len(), 1);
        let their_pk = sign::verify(&ex.keys[0], server_pk).expect("signed by the server key");
        let their_pk = box_::PublicKey::from_slice(&their_pk).unwrap();
        // Clients require signed parameters from a server that sets this bit.
        assert_eq!(their_pk.0[31] & 0x80, 0);
        let (our_pk, our_sk) = box_::gen_keypair();
        let key = secretbox::gen_key();
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let sealed = box_::seal(&key.0, &nonce, &their_pk, &our_sk);
        let mut msg = RendezvousMessage::new();
        msg.set_key_exchange(KeyExchange {
            keys: vec![our_pk.0.to_vec().into(), sealed.into()],
            ..Default::default()
        });
        (msg.write_to_bytes().unwrap().into(), Encrypt::new(key))
    }

    #[test]
    fn both_sides_end_up_with_the_same_key() {
        let (server_pk, server_sk) = sign::gen_keypair();
        let (offer, first) = Offer::new(&server_sk).unwrap();
        let (answer, mut client) = client_answer(&first, &server_pk);
        let (mut open, mut seal) = offer.accept(&answer).expect("accepted");

        let mut frame = BytesMut::from(&client.enc(b"from the client")[..]);
        open.dec(&mut frame).unwrap();
        assert_eq!(&frame[..], b"from the client");
        let mut frame = BytesMut::from(&seal.enc(b"from the server")[..]);
        client.dec(&mut frame).unwrap();
        assert_eq!(&frame[..], b"from the server");
    }

    #[test]
    fn anything_else_is_not_an_answer() {
        let (_, server_sk) = sign::gen_keypair();
        let (offer, first) = Offer::new(&server_sk).unwrap();
        // The server's own offer has one key, an answer has two.
        assert!(offer.accept(&first).is_none());
        assert!(offer.accept(b"not protobuf at all").is_none());
        let mut msg = RendezvousMessage::new();
        msg.set_key_exchange(KeyExchange {
            keys: vec![vec![1u8; 32].into(), vec![2u8; 48].into()],
            ..Default::default()
        });
        assert!(offer.accept(&msg.write_to_bytes().unwrap()).is_none());
    }
}
