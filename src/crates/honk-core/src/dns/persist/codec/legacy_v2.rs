use std::{net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, sync::Arc, time::Duration};

use honk_dns::{
    cache::{CacheKey, KeyIdentity},
    ir::CompiledPipeline,
    outcome::{FlightAnswer, FreshCacheEntry, OutcomeStatus, ProjectionPermission},
    query::{IngressProfile, QueryContext},
    response::ResponseTemplate,
};
use tokio::time::Instant;

use super::DecodeError;

const MAGIC: &[u8; 4] = b"HDNS";
const VERSION: u8 = 2;

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], DecodeError> {
    bytes.split_off(..N).and_then(|b| b.try_into().ok()).ok_or(DecodeError::Corrupt)
}

fn field<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], DecodeError> {
    let n = u32::from_be_bytes(take(bytes)?) as usize;
    if n > (1 << 20) { return Err(DecodeError::Corrupt); }
    bytes.split_off(..n).ok_or(DecodeError::Corrupt)
}

fn read_address(bytes: &mut &[u8]) -> Result<SocketAddr, DecodeError> {
    let ip = match take::<1>(bytes)?[0] {
        0 => IpAddr::V4(Ipv4Addr::from(take::<4>(bytes)?)),
        1 => IpAddr::V6(Ipv6Addr::from(take::<16>(bytes)?)),
        _ => return Err(DecodeError::Corrupt),
    };
    Ok(SocketAddr::new(ip, u16::from_be_bytes(take(bytes)?)))
}

pub(super) fn decode(
    suffix: &str,
    row: &[u8],
    pipeline: &CompiledPipeline,
    now: u64,
) -> Result<(CacheKey, FlightAnswer), DecodeError> {
    let mut bytes = row;
    if take::<4>(&mut bytes)? != *MAGIC || take::<1>(&mut bytes)?[0] != VERSION {
        return Err(DecodeError::Corrupt);
    }
    let expires = u64::from_be_bytes(take(&mut bytes)?);
    let key_bytes = field(&mut bytes)?;
    let response = field(&mut bytes)?;
    if !bytes.is_empty() || crate::configuration::digest(key_bytes) != suffix {
        return Err(DecodeError::Corrupt);
    }

    let mut key = key_bytes;
    let wire = field(&mut key)?;
    let ingress = match take::<1>(&mut key)?[0] {
        0 => IngressProfile::Udp { advertised_size: u16::from_be_bytes(take(&mut key)?) },
        1 => IngressProfile::Tcp,
        2 => IngressProfile::Api,
        3 => IngressProfile::Internal,
        _ => return Err(DecodeError::Corrupt),
    };
    match take::<1>(&mut key)?[0] {
        0 => return Err(DecodeError::PolicyMismatch),
        1 => {
            let digest = take::<32>(&mut key)?;
            // The current PolicyId is a compact digest. The legacy canonical
            // bytes are consumed to validate the v2 record structure, but the
            // current pipeline no longer exposes that representation. Restore
            // only an exact active-policy digest match; never trust the legacy
            // canonical payload alone because it omits artifact fingerprints.
            let _legacy_canonical = field(&mut key)?;
            if digest != pipeline.policy.0 {
                return Err(DecodeError::PolicyMismatch);
            }
        }
        _ => return Err(DecodeError::Corrupt),
    }

    let query = QueryContext::parse_with_profile(wire, ingress).map_err(|_| DecodeError::Corrupt)?;
    if !query.is_cacheable() || query.canonical_wire() != wire {
        return Err(DecodeError::Corrupt);
    }
    let (resolve_cache_id, asis_dst, leaf) = match take::<1>(&mut key)?[0] {
        0 => {
            let tag = std::str::from_utf8(field(&mut key)?).map_err(|_| DecodeError::Corrupt)?;
            let id = pipeline.resolve_cache_id(tag).ok_or(DecodeError::PolicyMismatch)?;
            (id, None, tag.to_owned())
        }
        1 => {
            let address = read_address(&mut key)?;
            let (domain, _) = honk_dns::wire::parse_dns_question(wire).ok_or(DecodeError::Corrupt)?;
            let id = pipeline.request_id(&query, &domain).ok_or(DecodeError::PolicyMismatch)?;
            (id, Some(address), "asis".to_owned())
        }
        _ => return Err(DecodeError::Corrupt),
    };
    // The v2 cache key distinguished Resolve from Refresh. The current cache
    // no longer has a separate refresh key, so only restore ordinary Resolve
    // entries; restoring a refresh-only row as a normal cache hit is unsafe.
    match take::<1>(&mut key)?[0] {
        0 => {}
        1 => return Err(DecodeError::Corrupt),
        _ => return Err(DecodeError::Corrupt),
    }
    if !key.is_empty() { return Err(DecodeError::Corrupt); }
    if honk_dns::response::is_truncated(response)
        || honk_dns::response::response_rcode(response).map_err(|_| DecodeError::Corrupt)? != 0 {
        return Err(DecodeError::Corrupt);
    }

    let ttl = expires.checked_sub(now).filter(|v| *v != 0).ok_or(DecodeError::Stale)?;
    if !pipeline.can_restore_leaf(resolve_cache_id, asis_dst.is_some(), &leaf) {
        return Err(DecodeError::Corrupt);
    }
    let resolver = pipeline.resolve_label(resolve_cache_id).ok_or(DecodeError::Corrupt)?.clone();
    let template = ResponseTemplate::validate(&query, response).map_err(|_| DecodeError::Corrupt)?;
    let status = OutcomeStatus::Accepted;
    let projection = ProjectionPermission::from_answer(&query, response, status, false);
    let key = CacheKey {
        identity: KeyIdentity::new(&query, pipeline.policy),
        resolve_cache_id,
        asis_dst,
    };
    Ok((key, FlightAnswer {
        template: Arc::new(template),
        winning_view: pipeline.default_view(),
        status,
        projection,
        fresh: FreshCacheEntry {
            revision: None,
            expires_at: Instant::now() + Duration::from_secs(ttl),
            shared_flight: false,
        },
        resolver,
        leaf: Some(Arc::from(leaf)),
    }))
}
