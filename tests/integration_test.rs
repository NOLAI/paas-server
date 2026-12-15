use actix_web::body::to_bytes;
use actix_web::dev::Service;
use actix_web::web::Data;
use actix_web::{test, web, App, HttpMessage};
use libpep::client::prelude::{Attribute, EncryptedAttribute, EncryptedPseudonym, Pseudonym};
use libpep::client::{decrypt, decrypt_batch, encrypt, encrypt_batch};
use libpep::contexts::{EncryptionContext, PseudonymizationDomain};
use libpep::data::json::{EncryptedPepJsonValue, PepJsonBuilder};
use libpep::data::long::{
    LongAttribute, LongEncryptedAttribute, LongEncryptedPseudonym, LongPseudonym,
};
use libpep::data::padding::Padded;
use libpep::data::records::{EncryptedRecord, LongEncryptedRecord};
use libpep::data::simple::ElGamalEncryptable;
use libpep::factors::{Factor, PseudonymizationSecret, RekeyingSecret};
use libpep::keys::distribution::BlindingFactor;
use libpep::keys::{
    make_global_keys, make_session_keys, AttributeSessionPublicKey, PseudonymSessionPublicKey,
    PublicKey, SessionKeys, SessionPublicKeys,
};
use libpep::transcryptor::DistributedTranscryptor;
use paas_api::sessions::StartSessionResponse;
use paas_api::transcrypt::{
    PseudonymizationResponse, TranscryptionBatchResponse, TranscryptionResponse,
};
use paas_server::access_rules::{AccessRules, Permission};
use paas_server::application::sessions::start_session;
use paas_server::application::transcrypt::{pseudonymize, transcrypt, transcrypt_batch};
use paas_server::auth::core::AuthInfo;
use paas_server::session_storage::{InMemorySessionStorage, SessionStorage};
use serde_json::json;
use std::time::Duration;

/// Creates the test app with all the necessary services configured
fn create_test_config() -> (
    AuthInfo,
    AccessRules,
    Box<dyn SessionStorage>,
    DistributedTranscryptor,
) {
    let auth_user = AuthInfo {
        name: "test".to_string(),
        sub: "test_sub".to_string(),
        groups: vec!["group1".to_string()],
    };
    let permission = Permission {
        usergroups: vec!["group1".to_string()],
        start: Some(chrono::Utc::now() - chrono::Duration::hours(1)),
        end: Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        from: vec![PseudonymizationDomain::from("domain1")],
        to: vec![PseudonymizationDomain::from("domain2")],
    };
    let access_rules = AccessRules {
        allow: vec![permission],
    };
    let session_storage: Box<dyn SessionStorage> =
        Box::new(InMemorySessionStorage::new(Duration::from_secs(10), 10));
    let pep_system = DistributedTranscryptor::new(
        PseudonymizationSecret::from("pseudonymization_secret".as_bytes().to_vec()),
        RekeyingSecret::from("encryption_secret".as_bytes().to_vec()),
        BlindingFactor::from_hex(
            "b791602b934f8506c4d39600665034c5838e40653b991a5b100ba50139eaa605",
        )
        .unwrap(),
    );

    (auth_user, access_rules, session_storage, pep_system)
}

/// Session keys for testing
fn get_test_session_keys() -> (PseudonymSessionPublicKey, AttributeSessionPublicKey) {
    // Generated with peppy using: generate-session-keys 40116e3e779af820137a7999b985a6fadbc9fbd44750cf1dce44c29ef3d3ce0a encryption_secret session_context
    let psk_p = PseudonymSessionPublicKey::from_hex(
        "8a80494c8fb18a09abbd356ed6b32c050036234bb618f71ceb3ea84e3fd55751",
    )
    .unwrap();
    let psk_a = AttributeSessionPublicKey::from_hex(
        "8a80494c8fb18a09abbd356ed6b32c050036234bb618f71ceb3ea84e3fd55751",
    )
    .unwrap();
    (psk_p, psk_a)
}

#[actix_web::test]
async fn test_start_session_and_pseudonymize() {
    let (auth_user, access_rules, session_storage, pep_system) = create_test_config();

    let app = test::init_service(
        App::new()
            .wrap(actix_web::middleware::Logger::default())
            .app_data(Data::new(access_rules))
            .app_data(Data::new(session_storage))
            .app_data(Data::new(pep_system))
            .service(
                web::scope("")
                    .service(web::scope("sessions").route("/start", web::post().to(start_session)))
                    .route(
                        paas_api::paths::pseudonymize_path::<EncryptedPseudonym>().as_str(),
                        web::post().to(pseudonymize::<EncryptedPseudonym>),
                    ),
            ),
    )
    .await;

    // Start a session
    let req = test::TestRequest::post()
        .uri("/sessions/start")
        .to_request();
    req.extensions_mut().insert(auth_user.clone());
    let resp = app.call(req).await.unwrap();
    let body = to_bytes(resp.into_body()).await.unwrap();
    let start_session_response: StartSessionResponse = serde_json::from_slice(&body).unwrap();

    // Test pseudonymization
    let keys = sender_keys();
    let pseudonym = Pseudonym::random(&mut rand::rng());
    let pseudonymize_path = paas_api::paths::pseudonymize_path::<EncryptedPseudonym>();
    let req = test::TestRequest::post()
        .uri(&pseudonymize_path)
        .set_json(json!({
            "encrypted": encrypt(&pseudonym, &keys.pseudonym.public, &mut rand::rng()),
            "public_key": keys.pseudonym.public,
            "domain_from": PseudonymizationDomain::from("domain1"),
            "domain_to": PseudonymizationDomain::from("domain2"),
            "session_from": start_session_response.session_id,
            "session_to": start_session_response.session_id,
        }))
        .to_request();
    req.extensions_mut().insert(auth_user.clone());
    let resp = app.call(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = to_bytes(resp.into_body()).await.unwrap();
    let response: PseudonymizationResponse<EncryptedPseudonym> =
        serde_json::from_slice(&body).unwrap();

    // The session is the same, so the sender can decrypt the result.
    assert_eq!(response.public_key, keys.pseudonym.public);
    assert_eq!(
        decrypt(&response.result, &keys.pseudonym.secret).to_hex(),
        pseudonym_in_domain2(&pseudonym)
    );
}

/// The keys of a sender, for data that is encrypted in any session.
fn sender_keys() -> SessionKeys {
    let (_, global) = make_global_keys(&mut rand::rng());
    let secret = RekeyingSecret::from(b"another secret".to_vec());
    make_session_keys(&global, &EncryptionContext::from("sender"), &secret)
}

fn pseudonym_in_domain2(pseudonym: &Pseudonym) -> String {
    let (_, _, _, pep_system) = create_test_config();
    let session = EncryptionContext::from("any");
    let info = pep_system.pseudonymization_info(
        &PseudonymizationDomain::from("domain1"),
        &PseudonymizationDomain::from("domain2"),
        &session,
        &session,
    );
    (info.s.scalar() * *pseudonym.value()).to_hex()
}

#[actix_web::test]
async fn test_transcrypt_batch_of_json() {
    let (auth_user, access_rules, session_storage, pep_system) = create_test_config();
    let session = session_storage
        .start_session(auth_user.sub.clone())
        .unwrap();
    let app = test::init_service(
        App::new()
            .app_data(Data::new(access_rules))
            .app_data(Data::new(session_storage))
            .app_data(Data::new(pep_system))
            .route(
                "/batch",
                web::post().to(transcrypt_batch::<EncryptedPepJsonValue>),
            ),
    )
    .await;

    let keys = sender_keys();
    let pseudonyms: Vec<Pseudonym> = (0..20)
        .map(|_| Pseudonym::random(&mut rand::rng()))
        .collect();
    let records: Vec<_> = pseudonyms
        .iter()
        .enumerate()
        .map(|(n, p)| {
            PepJsonBuilder::from_json(&json!({ "n": n }), &[])
                .unwrap()
                .pseudonym_hex("id", &p.to_hex())
                .unwrap()
                .build()
        })
        .collect();
    let mut body = json!({
        "encrypted": encrypt_batch(&records, &keys.public(), &mut rand::rng()).unwrap(),
        "domain_from": PseudonymizationDomain::from("domain1"),
        "domain_to": PseudonymizationDomain::from("domain2"),
        "session_from": EncryptionContext::from(session.as_str()),
        "session_to": EncryptionContext::from(session.as_str()),
    });
    let send = |body: &serde_json::Value| {
        let req = test::TestRequest::post()
            .uri("/batch")
            .set_json(body)
            .to_request();
        req.extensions_mut().insert(auth_user.clone());
        app.call(req)
    };

    let resp = send(&body).await.unwrap();
    assert_eq!(resp.status(), 200);
    let response: TranscryptionBatchResponse<EncryptedPepJsonValue> =
        serde_json::from_slice(&to_bytes(resp.into_body()).await.unwrap()).unwrap();
    let batch = response.result.decode().unwrap();
    assert_eq!(*batch.public_key(), keys.public());
    let mut result: Vec<_> = decrypt_batch(&batch, &keys)
        .unwrap()
        .iter()
        .map(|record| record.to_value().unwrap())
        .map(|v| {
            (
                v["n"].as_u64().unwrap(),
                v["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    result.sort();
    let expected: Vec<_> = (0..)
        .zip(pseudonyms.iter().map(pseudonym_in_domain2))
        .collect();
    assert_eq!(result, expected);

    // A batch with something that is not a ciphertext
    let mut invalid = body.clone();
    invalid["encrypted"]["items"][3] = json!("x");
    assert_eq!(send(&invalid).await.unwrap().status(), 400);

    // Not allowed by the access rules, and a session of somebody else.
    body["domain_to"] = json!(PseudonymizationDomain::from("domain3"));
    assert_eq!(send(&body).await.unwrap().status(), 403);
    body["domain_to"] = json!(PseudonymizationDomain::from("domain2"));
    body["session_to"] = json!(EncryptionContext::from("other_abc"));
    assert_eq!(send(&body).await.unwrap().status(), 404);
}

#[actix_web::test]
async fn test_transcrypt_encrypted_record() {
    let (auth_user, access_rules, session_storage, pep_system) = create_test_config();
    let (psk_p, psk_a) = get_test_session_keys();
    let mut rng = rand::rng();

    let app = test::init_service(
        App::new()
            .wrap(actix_web::middleware::Logger::default())
            .app_data(Data::new(access_rules))
            .app_data(Data::new(session_storage))
            .app_data(Data::new(pep_system))
            .service(
                web::scope("")
                    .service(web::scope("sessions").route("/start", web::post().to(start_session)))
                    .route(
                        paas_api::paths::transcrypt_path::<EncryptedRecord>().as_str(),
                        web::post().to(transcrypt::<EncryptedRecord>),
                    ),
            ),
    )
    .await;

    // Start a session
    let req = test::TestRequest::post()
        .uri("/sessions/start")
        .to_request();
    req.extensions_mut().insert(auth_user.clone());
    let resp = app.call(req).await.unwrap();
    let body = to_bytes(resp.into_body()).await.unwrap();
    let start_session_response: StartSessionResponse = serde_json::from_slice(&body).unwrap();

    // Create test data with EncryptedRecord (short pseudonym and attribute only)
    let pseudonym = Pseudonym::from_string_padded("short_pseudo").unwrap();
    let attribute = Attribute::from_string_padded("short_attr").unwrap();

    let test_record = EncryptedRecord {
        pseudonyms: vec![encrypt(&pseudonym, &psk_p, &mut rng)],
        attributes: vec![encrypt(&attribute, &psk_a, &mut rng)],
    };

    // Test transcrypt for EncryptedRecord
    let transcrypt_path = paas_api::paths::transcrypt_path::<EncryptedRecord>();
    let req = test::TestRequest::post()
        .uri(&transcrypt_path)
        .set_json(json!({
            "domain_from": PseudonymizationDomain::from("domain1"),
            "domain_to": PseudonymizationDomain::from("domain2"),
            "session_from": start_session_response.session_id.clone(),
            "session_to": start_session_response.session_id.clone(),
            "encrypted": test_record,
            "public_key": SessionPublicKeys { pseudonym: psk_p, attribute: psk_a }
        }))
        .to_request();

    req.extensions_mut().insert(auth_user.clone());
    let resp = app.call(req).await.unwrap();

    // Verify the response
    assert_eq!(resp.status(), 200);
    let body = to_bytes(resp.into_body()).await.unwrap();
    let transcryption_response: TranscryptionResponse<EncryptedRecord> =
        serde_json::from_slice(&body).unwrap();

    // Verify we got back a transcrypted record with the expected structure
    assert_eq!(transcryption_response.result.pseudonyms.len(), 1);
    assert_eq!(transcryption_response.result.attributes.len(), 1);
}

#[actix_web::test]
async fn test_transcrypt_long_encrypted_record() {
    let (auth_user, access_rules, session_storage, pep_system) = create_test_config();
    let (psk_p, psk_a) = get_test_session_keys();
    let mut rng = rand::rng();

    let app = test::init_service(
        App::new()
            .wrap(actix_web::middleware::Logger::default())
            .app_data(Data::new(access_rules))
            .app_data(Data::new(session_storage))
            .app_data(Data::new(pep_system))
            .service(
                web::scope("")
                    .service(web::scope("sessions").route("/start", web::post().to(start_session)))
                    .route(
                        paas_api::paths::transcrypt_path::<LongEncryptedRecord>().as_str(),
                        web::post().to(transcrypt::<LongEncryptedRecord>),
                    ),
            ),
    )
    .await;

    // Start a session
    let req = test::TestRequest::post()
        .uri("/sessions/start")
        .to_request();
    req.extensions_mut().insert(auth_user.clone());
    let resp = app.call(req).await.unwrap();
    let body = to_bytes(resp.into_body()).await.unwrap();
    let start_session_response: StartSessionResponse = serde_json::from_slice(&body).unwrap();

    // Create test data with LongEncryptedRecord (for data exceeding 16 bytes)
    let long_pseudonym =
        LongPseudonym::from_string_padded("This is a very long pseudonym that exceeds 16 bytes");
    let long_attribute = LongAttribute::from_string_padded("This is a very long attribute value");

    let encrypted_pseudonyms: Vec<EncryptedPseudonym> = long_pseudonym
        .0
        .iter()
        .map(|p| encrypt(p, &psk_p, &mut rng))
        .collect();

    let encrypted_attributes: Vec<EncryptedAttribute> = long_attribute
        .0
        .iter()
        .map(|a| encrypt(a, &psk_a, &mut rng))
        .collect();

    let test_record = LongEncryptedRecord {
        pseudonyms: vec![LongEncryptedPseudonym(encrypted_pseudonyms)],
        attributes: vec![LongEncryptedAttribute(encrypted_attributes)],
    };

    // Test transcrypt for LongEncryptedRecord
    let transcrypt_path = paas_api::paths::transcrypt_path::<LongEncryptedRecord>();
    let req = test::TestRequest::post()
        .uri(&transcrypt_path)
        .set_json(json!({
            "domain_from": PseudonymizationDomain::from("domain1"),
            "domain_to": PseudonymizationDomain::from("domain2"),
            "session_from": start_session_response.session_id.clone(),
            "session_to": start_session_response.session_id.clone(),
            "encrypted": test_record,
            "public_key": SessionPublicKeys { pseudonym: psk_p, attribute: psk_a }
        }))
        .to_request();

    req.extensions_mut().insert(auth_user.clone());
    let resp = app.call(req).await.unwrap();

    // Verify the response
    assert_eq!(resp.status(), 200);
    let body = to_bytes(resp.into_body()).await.unwrap();
    let transcryption_response: TranscryptionResponse<LongEncryptedRecord> =
        serde_json::from_slice(&body).unwrap();

    // Verify we got back a transcrypted record with the expected structure
    assert_eq!(transcryption_response.result.pseudonyms.len(), 1);
    assert_eq!(transcryption_response.result.attributes.len(), 1);
    // LongPseudonym for 52 chars needs ceil(52/16) = 4 pseudonym chunks
    assert_eq!(transcryption_response.result.pseudonyms[0].0.len(), 4);
    // LongAttribute for 35 chars needs ceil(35/16) = 3 attribute chunks
    assert_eq!(transcryption_response.result.attributes[0].0.len(), 3);
}

#[actix_web::test]
async fn test_transcrypt_encrypted_pep_json() {
    let (auth_user, access_rules, session_storage, pep_system) = create_test_config();
    let (psk_p, psk_a) = get_test_session_keys();
    let mut rng = rand::rng();

    let app = test::init_service(
        App::new()
            .wrap(actix_web::middleware::Logger::default())
            .app_data(Data::new(access_rules))
            .app_data(Data::new(session_storage))
            .app_data(Data::new(pep_system))
            .service(
                web::scope("")
                    .service(web::scope("sessions").route("/start", web::post().to(start_session)))
                    .route(
                        paas_api::paths::transcrypt_path::<EncryptedPepJsonValue>().as_str(),
                        web::post().to(transcrypt::<EncryptedPepJsonValue>),
                    ),
            ),
    )
    .await;

    // Start a session
    let req = test::TestRequest::post()
        .uri("/sessions/start")
        .to_request();
    req.extensions_mut().insert(auth_user.clone());
    let resp = app.call(req).await.unwrap();
    let body = to_bytes(resp.into_body()).await.unwrap();
    let start_session_response: StartSessionResponse = serde_json::from_slice(&body).unwrap();

    // Create test data with EncryptedPepJsonValue
    // EncryptedPepJsonValue::Pseudonym expects a LongEncryptedPseudonym
    let pseudonym = Pseudonym::from_string_padded("json_pseudo_val").unwrap();
    let encrypted_pseudonym = encrypt(&pseudonym, &psk_p, &mut rng);
    let test_json = EncryptedPepJsonValue::Pseudonym(encrypted_pseudonym);

    // Test transcrypt for EncryptedPepJsonValue
    let transcrypt_path = paas_api::paths::transcrypt_path::<EncryptedPepJsonValue>();
    let req = test::TestRequest::post()
        .uri(&transcrypt_path)
        .set_json(json!({
            "domain_from": PseudonymizationDomain::from("domain1"),
            "domain_to": PseudonymizationDomain::from("domain2"),
            "session_from": start_session_response.session_id.clone(),
            "session_to": start_session_response.session_id.clone(),
            "encrypted": test_json,
            "public_key": SessionPublicKeys { pseudonym: psk_p, attribute: psk_a }
        }))
        .to_request();

    req.extensions_mut().insert(auth_user.clone());
    let resp = app.call(req).await.unwrap();

    // Verify the response
    assert_eq!(resp.status(), 200);
    let body = to_bytes(resp.into_body()).await.unwrap();
    let transcryption_response: TranscryptionResponse<EncryptedPepJsonValue> =
        serde_json::from_slice(&body).unwrap();

    // Verify we got back a transcrypted JSON value of the expected type
    match transcryption_response.result {
        EncryptedPepJsonValue::Pseudonym(_) => {
            // Expected - we sent an encrypted pseudonym, we should get one back
        }
        _ => panic!("Expected Pseudonym variant"),
    }
}
