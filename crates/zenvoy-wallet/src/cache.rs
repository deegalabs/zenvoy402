//! Minimal in-memory compact block cache for `zcash_client_backend::sync::run`.
//! Blocks are only held for the duration of one sync call.

use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{Arc, Mutex, MutexGuard},
};

use async_trait::async_trait;
use zcash_client_backend::{
    data_api::{
        chain::{error as chain_error, BlockCache, BlockSource},
        scanning::ScanRange,
    },
    proto::compact_formats::CompactBlock,
};
use zcash_protocol::consensus::BlockHeight;

#[derive(Clone, Default)]
pub struct MemBlockCache(Arc<Mutex<BTreeMap<u32, CompactBlock>>>);

impl MemBlockCache {
    /// Test fixture: a cache that already holds `blocks`.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn from_blocks(blocks: Vec<CompactBlock>) -> Self {
        let cache = Self::default();
        {
            let mut held = cache.guard();
            for block in blocks {
                if let Ok(height) = u32::try_from(block.height) {
                    held.insert(height, block);
                }
            }
        }
        cache
    }

    fn guard(&self) -> MutexGuard<'_, BTreeMap<u32, CompactBlock>> {
        // A poisoned lock only means another sync task panicked mid-insert; the map is still
        // structurally valid and blocks are re-validated by the scanner.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn range_bounds(range: &ScanRange) -> (u32, u32) {
    (
        u32::from(range.block_range().start),
        u32::from(range.block_range().end),
    )
}

impl BlockSource for MemBlockCache {
    type Error = Infallible;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), chain_error::Error<WalletErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), chain_error::Error<WalletErrT, Self::Error>>,
    {
        let start = from_height.map(u32::from).unwrap_or(0);
        let blocks: Vec<CompactBlock> = self
            .guard()
            .range(start..)
            .take(limit.unwrap_or(usize::MAX))
            .map(|(_, b)| b.clone())
            .collect();
        for b in blocks {
            with_block(b)?;
        }
        Ok(())
    }
}

#[async_trait]
impl BlockCache for MemBlockCache {
    fn get_tip_height(
        &self,
        range: Option<&ScanRange>,
    ) -> Result<Option<BlockHeight>, Self::Error> {
        let g = self.guard();
        let tip = match range {
            Some(r) => {
                let (s, e) = range_bounds(r);
                g.range(s..e).next_back().map(|(h, _)| *h)
            }
            None => g.keys().next_back().copied(),
        };
        Ok(tip.map(BlockHeight::from_u32))
    }

    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
        let (s, e) = range_bounds(range);
        Ok(self.guard().range(s..e).map(|(_, b)| b.clone()).collect())
    }

    async fn insert(&self, compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
        let mut g = self.guard();
        for b in compact_blocks {
            if let Ok(h) = u32::try_from(b.height) {
                g.insert(h, b);
            }
        }
        Ok(())
    }

    async fn delete(&self, range: ScanRange) -> Result<(), Self::Error> {
        let (s, e) = range_bounds(&range);
        self.guard().retain(|h, _| !(s..e).contains(h));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_client_backend::data_api::scanning::ScanPriority;

    fn block(h: u64) -> CompactBlock {
        CompactBlock {
            height: h,
            ..Default::default()
        }
    }

    fn range(s: u32, e: u32) -> ScanRange {
        ScanRange::from_parts(
            BlockHeight::from_u32(s)..BlockHeight::from_u32(e),
            ScanPriority::Historic,
        )
    }

    #[tokio::test]
    async fn insert_read_tip_delete() {
        let c = MemBlockCache::default();
        c.insert(vec![block(10), block(11), block(12)])
            .await
            .unwrap();
        assert_eq!(
            c.get_tip_height(None).unwrap(),
            Some(BlockHeight::from_u32(12))
        );
        assert_eq!(
            c.get_tip_height(Some(&range(10, 12))).unwrap(),
            Some(BlockHeight::from_u32(11))
        );
        assert_eq!(c.read(&range(11, 13)).await.unwrap().len(), 2);
        c.delete(range(10, 12)).await.unwrap();
        assert_eq!(c.read(&range(0, 100)).await.unwrap().len(), 1);
    }
}
