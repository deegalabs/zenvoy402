//! DEMO ONLY. "Is this transaction mined, and how deep?" from lightwalletd, in one place.
//!
//! lightwalletd's `RawTransaction.height` has three meanings (zcash_client_backend 0.26,
//! `proto/service.rs`): 0 = in the mempool, `u64::MAX` = mined in a block that is not on the
//! main chain, anything else = mined at that height. Only the last counts as mined.

use std::time::Duration;

use zcash_client_backend::proto::service;

/// The block a transaction was mined in on the main chain, or `None` (mempool, orphaned block,
/// or a height that does not fit a block height).
pub fn mined_height(raw_height: u64) -> Option<u32> {
    if raw_height == 0 || raw_height == u64::MAX {
        return None;
    }
    u32::try_from(raw_height).ok()
}

/// Confirmations of a transaction mined at `mined` when the chain tip is `tip`: 0 when not
/// mined, and 0 when the tip is behind the block (a lagging or inconsistent server), never a
/// positive number for something that is not under the tip.
pub fn confirmations(mined: Option<u32>, tip: u32) -> u32 {
    mined
        .and_then(|h| tip.checked_sub(h))
        .map_or(0, |depth| depth.saturating_add(1))
}

/// A transaction as lightwalletd returned it.
#[derive(Debug, Clone)]
pub struct Lookup {
    /// The raw transaction bytes exactly as served.
    pub data: Vec<u8>,
    /// Main-chain block height, if mined.
    pub mined: Option<u32>,
    /// Chain tip seen in the same lookup.
    pub tip: u32,
}

impl Lookup {
    pub fn confirmations(&self) -> u32 {
        confirmations(self.mined, self.tip)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LookupError {
    #[error("txid is not 64 hex characters")]
    BadTxid,
    #[error("transaction not found")]
    NotFound,
    #[error("lightwalletd: {0}")]
    Upstream(String),
    #[error("lightwalletd did not answer within {0:?}")]
    Timeout(Duration),
}

/// Parses a display-order txid (64 hex characters, as explorers and x402 carry it) into the
/// byte order lightwalletd's `TxFilter.hash` expects (reversed).
pub fn txid_to_filter_hash(txid: &str) -> Result<Vec<u8>, LookupError> {
    if txid.len() != 64 {
        return Err(LookupError::BadTxid);
    }
    let mut hash = hex::decode(txid).map_err(|_| LookupError::BadTxid)?;
    hash.reverse();
    Ok(hash)
}

/// Fetches the chain tip and the transaction from lightwalletd, each bounded by `timeout`.
pub async fn lookup(
    client: &mut zenvoy_wallet::Client,
    txid: &str,
    timeout: Duration,
) -> Result<Lookup, LookupError> {
    let hash = txid_to_filter_hash(txid)?;
    let tip = tokio::time::timeout(timeout, zenvoy_wallet::latest_height(client))
        .await
        .map_err(|_| LookupError::Timeout(timeout))?
        .map_err(|e| LookupError::Upstream(e.to_string()))?;
    let raw = tokio::time::timeout(
        timeout,
        client.get_transaction(service::TxFilter {
            hash,
            ..Default::default()
        }),
    )
    .await
    .map_err(|_| LookupError::Timeout(timeout))?
    .map_err(|status| match status.code() {
        tonic::Code::NotFound | tonic::Code::InvalidArgument => LookupError::NotFound,
        _ => LookupError::Upstream(status.code().to_string()),
    })?
    .into_inner();
    Ok(Lookup {
        mined: mined_height(raw.height),
        data: raw.data,
        tip,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mempool_and_orphaned_heights_are_not_mined() {
        assert_eq!(mined_height(0), None);
        assert_eq!(mined_height(u64::MAX), None);
        assert_eq!(mined_height(u64::from(u32::MAX) + 1), None);
        assert_eq!(mined_height(4_500_000), Some(4_500_000));
    }

    #[test]
    fn not_mined_has_zero_confirmations() {
        assert_eq!(confirmations(mined_height(0), 100), 0);
        assert_eq!(confirmations(mined_height(u64::MAX), 100), 0);
    }

    #[test]
    fn a_block_above_the_tip_has_zero_confirmations() {
        assert_eq!(confirmations(Some(101), 100), 0);
        assert_eq!(confirmations(Some(u32::MAX), 0), 0);
    }

    #[test]
    fn the_tip_block_has_one_confirmation() {
        assert_eq!(confirmations(Some(100), 100), 1);
        assert_eq!(confirmations(Some(90), 100), 11);
        assert_eq!(confirmations(Some(0), u32::MAX), u32::MAX);
    }

    #[test]
    fn txid_is_reversed_for_lightwalletd() {
        let txid = format!("{}{}", "00".repeat(31), "ff");
        let hash = txid_to_filter_hash(&txid).unwrap();
        assert_eq!(hash[0], 0xff);
        assert_eq!(hash[31], 0x00);
        assert!(matches!(
            txid_to_filter_hash("abc"),
            Err(LookupError::BadTxid)
        ));
        assert!(matches!(
            txid_to_filter_hash(&"zz".repeat(32)),
            Err(LookupError::BadTxid)
        ));
    }
}
