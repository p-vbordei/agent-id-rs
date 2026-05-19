use kindred_agent_id::{
    base58btc_decode, base58btc_encode, did_key_from_public_key, generate_key_pair,
    public_key_from_did_key, verification_method_id,
};

#[test]
fn roundtrip_did_key() {
    let kp = generate_key_pair();
    let did = did_key_from_public_key(&kp.public_key).unwrap();
    assert!(did.starts_with("did:key:z"));
    assert_eq!(public_key_from_did_key(&did).unwrap(), kp.public_key);
}

#[test]
fn rejects_wrong_length() {
    let err = did_key_from_public_key(&[0u8; 31]).unwrap_err().to_string();
    assert!(err.contains("32 bytes"));
}

#[test]
fn vm_id_for_did_key() {
    let did = "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX";
    let vm = verification_method_id(did).unwrap();
    assert_eq!(vm, format!("{did}#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX"));
}

#[test]
fn base58btc_roundtrip() {
    let data: Vec<u8> = (0u8..64u8).collect();
    let enc = base58btc_encode(&data);
    assert!(enc.starts_with('z'));
    assert_eq!(base58btc_decode(&enc).unwrap(), data);
}
