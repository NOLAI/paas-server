use crate::access_rules::AccessRules;
use crate::auth::core::AuthInfo;
use crate::errors::PAASServerError;
use crate::session_storage::SessionStorage;
use actix_web::web::Data;
use actix_web::{web, HttpResponse};
use libpep::contexts::EncryptionContext;
use libpep::data::batch::EncryptedBatch;
use libpep::data::traits::{Encrypted, HasStructure, Pseudonymizable, Rekeyable, Transcryptable};
use libpep::factors::{
    AttributeRekeyInfo, PseudonymRekeyInfo, PseudonymizationInfo, TranscryptionInfo,
};
use libpep::group::Ristretto255;
use libpep::keys::RekeyPublicKey;
use libpep::transcryptor::{DistributedTranscryptor, Transcryptor};
use log::{debug, error, info, warn};
use paas_api::json_batch::JsonBatch;
use paas_api::transcrypt::{
    PseudonymizationBatchRequest, PseudonymizationBatchResponse, PseudonymizationRequest,
    PseudonymizationResponse, PublicKeyOf, RekeyBatchRequest, RekeyBatchResponse, RekeyRequest,
    RekeyResponse, TranscryptionBatchRequest, TranscryptionBatchResponse, TranscryptionRequest,
    TranscryptionResponse,
};
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Derives the rekey info matching an encrypted type's [`Rekeyable::RekeyInfo`], so the
/// generic rekey handlers can pick pseudonym or attribute rekey info by type.
pub trait RekeyInfoFor {
    fn rekey_info_for(
        transcryptor: &Transcryptor,
        session_from: &EncryptionContext,
        session_to: &EncryptionContext,
    ) -> Self;
}

impl RekeyInfoFor for PseudonymRekeyInfo {
    fn rekey_info_for(
        transcryptor: &Transcryptor,
        session_from: &EncryptionContext,
        session_to: &EncryptionContext,
    ) -> Self {
        transcryptor.pseudonym_rekey_info(session_from, session_to)
    }
}

impl RekeyInfoFor for AttributeRekeyInfo {
    fn rekey_info_for(
        transcryptor: &Transcryptor,
        session_from: &EncryptionContext,
        session_to: &EncryptionContext,
    ) -> Self {
        transcryptor.attribute_rekey_info(session_from, session_to)
    }
}

/// Decode, convert and encode a batch, outside the threads that accept requests. Returns the result and
/// the number of items.
async fn convert_batch<T>(
    batch: JsonBatch<T>,
    convert: impl FnOnce(&mut EncryptedBatch<T>) + Send + 'static,
) -> Result<(JsonBatch<T>, usize), PAASServerError>
where
    T: Encrypted + HasStructure + Serialize + DeserializeOwned + 'static,
    PublicKeyOf<T>: Serialize + DeserializeOwned,
{
    web::block(move || {
        let mut batch = batch
            .decode()
            .map_err(|e| PAASServerError::InvalidBatch(e.to_string()))?;
        convert(&mut batch);
        let result =
            JsonBatch::encode(&batch).map_err(|e| PAASServerError::Internal(Box::new(e)))?;
        Ok((result, batch.len()))
    })
    .await
    .map_err(|e| PAASServerError::Internal(Box::new(e)))?
}

pub async fn pseudonymize<T>(
    item: web::Json<PseudonymizationRequest<T>>,
    access_rules: Data<AccessRules>,
    session_storage: Data<Box<dyn SessionStorage>>,
    pep_system: Data<DistributedTranscryptor>,
    user: web::ReqData<AuthInfo>,
) -> Result<HttpResponse, PAASServerError>
where
    T: Pseudonymizable<Group = Ristretto255> + Serialize + DeserializeOwned,
    PublicKeyOf<T>: Serialize + DeserializeOwned,
    PseudonymizationInfo: RekeyPublicKey<PublicKeyOf<T>>,
{
    let session_storage = session_storage.get_ref();
    let request = item.into_inner();

    debug!(
        "Processing pseudonymization request: domain={:?}→{:?} session={:?}→{:?} {}",
        request.domain_from, request.domain_to, request.session_from, request.session_to, *user
    );

    if !access_rules.has_access(&user, &request.domain_from, &request.domain_to) {
        warn!(
            "Access denied: domain={:?}→{:?} {:?}",
            request.domain_from, request.domain_to, *user
        );
        return Err(PAASServerError::AccessDenied {
            from: format!("{:?}", request.domain_from.clone()),
            to: format!("{:?}", request.domain_to.clone()),
        });
    }

    let session_valid =
        match session_storage.session_exists(user.sub.to_string(), request.session_to.clone()) {
            Ok(valid) => valid,
            Err(e) => {
                error!(
                    "Failed to check if session exists: session={:?} {}",
                    request.session_to, *user
                );
                return Err(PAASServerError::SessionError(Box::new(e)));
            }
        };

    if !session_valid {
        warn!(
            "Invalid session: session={:?} {}",
            request.session_to, *user
        );
        return Err(PAASServerError::InvalidSession(
            "Target session not owned by user".to_string(),
        ));
    }

    let pseudonymization_info = pep_system.pseudonymization_info(
        &request.domain_from,
        &request.domain_to,
        &request.session_from,
        &request.session_to,
    );

    let result = pep_system.pseudonymize(
        &request.encrypted,
        &pseudonymization_info,
        &request.public_key,
        &mut rand::rng(),
    );
    let public_key = pseudonymization_info.rekey_public_key(&request.public_key);

    info!(
        "Pseudonymized: domain={:?}→{:?} session={:?}→{:?} {}",
        request.domain_from, request.domain_to, request.session_from, request.session_to, *user
    );

    Ok(HttpResponse::Ok().json(PseudonymizationResponse { result, public_key }))
}

pub async fn pseudonymize_batch<T>(
    item: web::Json<PseudonymizationBatchRequest<T>>,
    access_rules: Data<AccessRules>,
    session_storage: Data<Box<dyn SessionStorage>>,
    pep_system: Data<DistributedTranscryptor>,
    user: web::ReqData<AuthInfo>,
) -> Result<HttpResponse, PAASServerError>
where
    T: Pseudonymizable<Group = Ristretto255>
        + HasStructure
        + Serialize
        + DeserializeOwned
        + 'static,
    PublicKeyOf<T>: Serialize + DeserializeOwned,
    PseudonymizationInfo: RekeyPublicKey<PublicKeyOf<T>>,
{
    let session_storage = session_storage.get_ref();
    let request = item.into_inner();

    debug!(
        "Processing batch pseudonymization request: domain={:?}→{:?} session={:?}→{:?} {}",
        request.domain_from, request.domain_to, request.session_from, request.session_to, *user
    );

    if !access_rules.has_access(&user, &request.domain_from, &request.domain_to) {
        warn!(
            "Access denied: domain={:?}→{:?} {}",
            request.domain_from, request.domain_to, *user
        );
        return Err(PAASServerError::AccessDenied {
            from: format!("{:?}", request.domain_from.clone()),
            to: format!("{:?}", request.domain_to.clone()),
        });
    }

    let session_valid =
        match session_storage.session_exists(user.sub.to_string(), request.session_to.clone()) {
            Ok(valid) => valid,
            Err(e) => {
                error!(
                    "Failed to check if session exists: session={:?} {}",
                    request.session_to, *user
                );
                return Err(PAASServerError::SessionError(Box::new(e)));
            }
        };

    if !session_valid {
        warn!(
            "Invalid session: session={:?} {}",
            request.session_to, *user
        );
        return Err(PAASServerError::InvalidSession(
            "Target session not owned by user".to_string(),
        ));
    }

    let pseudonymization_info = pep_system.pseudonymization_info(
        &request.domain_from,
        &request.domain_to,
        &request.session_from,
        &request.session_to,
    );

    let (result, batch_size) = convert_batch(request.encrypted, move |batch| {
        batch.pseudonymize(&pseudonymization_info, &mut rand::rng())
    })
    .await?;

    info!(
        "Pseudonymized batch: domain={:?}→{:?} session={:?}→{:?} count={} {}",
        request.domain_from,
        request.domain_to,
        request.session_from,
        request.session_to,
        batch_size,
        *user
    );

    Ok(HttpResponse::Ok().json(PseudonymizationBatchResponse { result }))
}

#[allow(unreachable_code)]
fn validate_rekey_request(
    _session_to: &EncryptionContext,
    _user: &AuthInfo,
    _session_storage: &dyn SessionStorage,
) -> Result<(), PAASServerError> {
    // TODO: check access rules!
    return Err(PAASServerError::Unauthorized(
        "Rekeying is currently disabled pending access rule implementation".to_string(),
    ));

    let session_valid =
        match _session_storage.session_exists(_user.sub.to_string(), _session_to.clone()) {
            Ok(valid) => valid,
            Err(e) => {
                error!(
                    "Failed to check if session exists: session={:?} {}",
                    _session_to, *_user
                );
                return Err(PAASServerError::SessionError(Box::new(e)));
            }
        };

    if !session_valid {
        warn!("Invalid session: session={:?} {}", _session_to, *_user);
        return Err(PAASServerError::InvalidSession(
            "Target session not owned by user".to_string(),
        ));
    }
    Ok(())
}

pub async fn rekey<T>(
    item: web::Json<RekeyRequest<T>>,
    _access_rules: Data<AccessRules>,
    session_storage: Data<Box<dyn SessionStorage>>,
    pep_system: Data<DistributedTranscryptor>,
    user: web::ReqData<AuthInfo>,
) -> Result<HttpResponse, PAASServerError>
where
    T: Rekeyable<Group = Ristretto255> + Serialize + DeserializeOwned,
    PublicKeyOf<T>: Serialize + DeserializeOwned,
    T::RekeyInfo: RekeyInfoFor + RekeyPublicKey<PublicKeyOf<T>>,
{
    let session_storage = session_storage.get_ref();
    let request = item.into_inner();

    debug!(
        "Processing rekey request: session={:?}→{:?} {}",
        request.session_from, request.session_to, *user
    );

    validate_rekey_request(&request.session_to, &user, session_storage.as_ref())?;

    let rekey_info =
        T::RekeyInfo::rekey_info_for(&pep_system, &request.session_from, &request.session_to);

    let result = pep_system.rekey(
        &request.encrypted,
        &rekey_info,
        &request.public_key,
        &mut rand::rng(),
    );
    let public_key = rekey_info.rekey_public_key(&request.public_key);

    info!(
        "Rekeyed: session={:?}→{:?} {}",
        request.session_from, request.session_to, *user
    );

    Ok(HttpResponse::Ok().json(RekeyResponse { result, public_key }))
}

pub async fn rekey_batch<T>(
    item: web::Json<RekeyBatchRequest<T>>,
    _access_rules: Data<AccessRules>,
    session_storage: Data<Box<dyn SessionStorage>>,
    pep_system: Data<DistributedTranscryptor>,
    user: web::ReqData<AuthInfo>,
) -> Result<HttpResponse, PAASServerError>
where
    T: Rekeyable<Group = Ristretto255> + HasStructure + Serialize + DeserializeOwned + 'static,
    PublicKeyOf<T>: Serialize + DeserializeOwned,
    T::RekeyInfo: RekeyInfoFor + RekeyPublicKey<PublicKeyOf<T>> + 'static,
{
    let session_storage = session_storage.get_ref();
    let request = item.into_inner();

    debug!(
        "Processing batch rekey request: session={:?}→{:?} {}",
        request.session_from, request.session_to, *user
    );
    validate_rekey_request(&request.session_to, &user, session_storage.as_ref())?;

    let rekey_info =
        T::RekeyInfo::rekey_info_for(&pep_system, &request.session_from, &request.session_to);

    let (result, batch_size) = convert_batch(request.encrypted, move |batch| {
        batch.rekey(&rekey_info, &mut rand::rng())
    })
    .await?;

    info!(
        "Rekeyed batch: session={:?}→{:?} count={} {}",
        request.session_from, request.session_to, batch_size, *user
    );

    Ok(HttpResponse::Ok().json(RekeyBatchResponse { result }))
}

pub async fn transcrypt<T>(
    item: web::Json<TranscryptionRequest<T>>,
    access_rules: Data<AccessRules>,
    session_storage: Data<Box<dyn SessionStorage>>,
    pep_system: Data<DistributedTranscryptor>,
    user: web::ReqData<AuthInfo>,
) -> Result<HttpResponse, PAASServerError>
where
    T: Transcryptable<Group = Ristretto255> + Serialize + DeserializeOwned,
    PublicKeyOf<T>: Serialize + DeserializeOwned,
    TranscryptionInfo: RekeyPublicKey<PublicKeyOf<T>>,
{
    let session_storage = session_storage.get_ref();
    let request = item.into_inner();

    debug!(
        "Processing transcrypt request: domain={:?}→{:?} session={:?}→{:?} {}",
        request.domain_from, request.domain_to, request.session_from, request.session_to, *user
    );

    if !access_rules.has_access(&user, &request.domain_from, &request.domain_to) {
        warn!(
            "Access denied: domain={:?}→{:?} {}",
            request.domain_from, request.domain_to, *user
        );
        return Err(PAASServerError::AccessDenied {
            from: format!("{:?}", request.domain_from.clone()),
            to: format!("{:?}", request.domain_to.clone()),
        });
    }

    let session_valid =
        match session_storage.session_exists(user.sub.to_string(), request.session_to.clone()) {
            Ok(valid) => valid,
            Err(e) => {
                error!(
                    "Failed to check if session exists: session={:?} {}",
                    request.session_to, *user
                );
                return Err(PAASServerError::SessionError(Box::new(e)));
            }
        };

    if !session_valid {
        warn!(
            "Invalid session: session={:?} {}",
            request.session_to, *user
        );
        return Err(PAASServerError::InvalidSession(
            "Target session not owned by user".to_string(),
        ));
    }

    let transcryption_info = pep_system.transcryption_info(
        &request.domain_from,
        &request.domain_to,
        &request.session_from,
        &request.session_to,
    );

    let result = pep_system.transcrypt(
        &request.encrypted,
        &transcryption_info,
        &request.public_key,
        &mut rand::rng(),
    );
    let public_key = transcryption_info.rekey_public_key(&request.public_key);

    info!(
        "Transcrypted: domain={:?}→{:?} session={:?}→{:?} {}",
        request.domain_from, request.domain_to, request.session_from, request.session_to, *user
    );

    Ok(HttpResponse::Ok().json(TranscryptionResponse { result, public_key }))
}

pub async fn transcrypt_batch<T>(
    item: web::Json<TranscryptionBatchRequest<T>>,
    access_rules: Data<AccessRules>,
    session_storage: Data<Box<dyn SessionStorage>>,
    pep_system: Data<DistributedTranscryptor>,
    user: web::ReqData<AuthInfo>,
) -> Result<HttpResponse, PAASServerError>
where
    T: Transcryptable<Group = Ristretto255> + HasStructure + Serialize + DeserializeOwned + 'static,
    PublicKeyOf<T>: Serialize + DeserializeOwned,
    TranscryptionInfo: RekeyPublicKey<PublicKeyOf<T>>,
{
    let session_storage = session_storage.get_ref();
    let request = item.into_inner();

    debug!(
        "Processing transcrypt batch request: domain={:?}→{:?} session={:?}→{:?} {}",
        request.domain_from, request.domain_to, request.session_from, request.session_to, *user
    );

    if !access_rules.has_access(&user, &request.domain_from, &request.domain_to) {
        warn!(
            "Access denied: domain={:?}→{:?} {}",
            request.domain_from, request.domain_to, *user
        );
        return Err(PAASServerError::AccessDenied {
            from: format!("{:?}", request.domain_from.clone()),
            to: format!("{:?}", request.domain_to.clone()),
        });
    }

    let session_valid =
        match session_storage.session_exists(user.sub.to_string(), request.session_to.clone()) {
            Ok(valid) => valid,
            Err(e) => {
                error!(
                    "Failed to check if session exists: session={:?} {}",
                    request.session_to, *user
                );
                return Err(PAASServerError::SessionError(Box::new(e)));
            }
        };

    if !session_valid {
        warn!(
            "Invalid session: session={:?} {}",
            request.session_to, *user
        );
        return Err(PAASServerError::InvalidSession(
            "Target session not owned by user".to_string(),
        ));
    }

    let transcryption_info = pep_system.transcryption_info(
        &request.domain_from,
        &request.domain_to,
        &request.session_from,
        &request.session_to,
    );

    let (result, batch_size) = convert_batch(request.encrypted, move |batch| {
        batch.transcrypt(&transcryption_info, &mut rand::rng())
    })
    .await?;

    info!(
        "Transcrypted: domain={:?}→{:?} session={:?}→{:?} count={} {}",
        request.domain_from,
        request.domain_to,
        request.session_from,
        request.session_to,
        batch_size,
        *user
    );

    Ok(HttpResponse::Ok().json(TranscryptionBatchResponse { result }))
}
