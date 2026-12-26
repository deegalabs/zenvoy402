//! Test fixture: an offline account that holds spendable Ironwood notes with a commitment tree,
//! so a test can run the real build path (propose, prove, sign, store) without a network.
//!
//! The notes arrive the way a sync delivers them: compact blocks carrying Ironwood actions
//! encrypted to the account's own address go through `scan_cached_blocks`. Nothing here is
//! compiled into the daemon (tests and the `test-support` feature only).

use orchard::{
    keys::Scope,
    note::{ExtractedNoteCommitment, RandomSeed, Rho},
    note_encryption::{IronwoodDomain, IronwoodNoteEncryption, COMPACT_NOTE_SIZE},
    value::NoteValue,
    Note, NoteVersion,
};
use zcash_client_backend::{
    data_api::{
        chain::{scan_cached_blocks, ChainState},
        AccountBirthday, WalletRead, WalletWrite,
    },
    proto::compact_formats::{ChainMetadata, CompactBlock, CompactOrchardAction, CompactTx},
};
use zcash_note_encryption::Domain;
use zcash_protocol::consensus::BlockHeight;

use zenvoy_keystore::UnlockedSeed;

use crate::{cache::MemBlockCache, db_err, Wallet, WalletError};

/// The fixture account's birthday. Above the testnet activation of NU7 and of the ZIP 2009 fee
/// schedule, so a transaction built on top of it is priced as on today's chain.
const BIRTHDAY: u32 = 4_600_000;
/// Blocks scanned above the birthday: the funding block and enough empty ones for a note
/// received from outside to be spendable under the default confirmations policy (10).
const BLOCKS: u32 = 12;
/// Target block time since NU7.
const BLOCK_SECS: u64 = 25;

fn block_hash(height: u32) -> Vec<u8> {
    height.to_le_bytes().repeat(8)
}

/// A 32-byte little-endian encoding of a small number: a valid field element, so it serves as
/// a nullifier and as the `rho` the scanner derives from it.
fn small_field_bytes(n: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    if let Some(first) = bytes.first_mut() {
        *first = n;
    }
    bytes
}

/// A version 3 (Ironwood) compact action paying `value` zats to `recipient`. `index` picks
/// the action's nullifier: no two actions of one fixture may share it.
pub fn ironwood_action(
    index: u8,
    recipient: orchard::Address,
    value: u64,
) -> Result<CompactOrchardAction, WalletError> {
    let nullifier = small_field_bytes(index.wrapping_add(1));
    let rho = Option::<Rho>::from(Rho::from_bytes(&nullifier))
        .ok_or_else(|| db_err("fixture: rho is not a field element"))?;
    // The first seed that is valid for this rho.
    let rseed = (0..=u8::MAX)
        .find_map(|seed| Option::<RandomSeed>::from(RandomSeed::from_bytes([seed; 32], &rho)))
        .ok_or_else(|| db_err("fixture: no valid note seed"))?;
    let note = Option::<Note>::from(Note::from_parts(
        recipient,
        NoteValue::from_raw(value),
        rho,
        rseed,
        NoteVersion::V3,
    ))
    .ok_or_else(|| db_err("fixture: note has no commitment"))?;
    let encryptor = IronwoodNoteEncryption::new(None, note, [0u8; 512]);
    let ciphertext = encryptor.encrypt_note_plaintext();
    let compact = ciphertext
        .0
        .get(..COMPACT_NOTE_SIZE)
        .ok_or_else(|| db_err("fixture: short note ciphertext"))?;
    Ok(CompactOrchardAction {
        nullifier: nullifier.to_vec(),
        cmx: ExtractedNoteCommitment::from(note.commitment())
            .to_bytes()
            .to_vec(),
        ephemeral_key: IronwoodDomain::epk_bytes(encryptor.epk()).0.to_vec(),
        ciphertext: compact.to_vec(),
    })
}

impl Wallet {
    /// Test fixture (feature `test-support`): creates the account offline and gives it one
    /// spendable Ironwood note per entry of `notes` (zats), received from outside in the first
    /// block above the birthday. The last scanned block carries the header time `tip_time`
    /// (the chain view, ADR-0031); each earlier one is 25 s older.
    pub fn fixture_funded_account(
        &mut self,
        seed: &UnlockedSeed,
        notes: &[u64],
        tip_time: u64,
    ) -> Result<(), WalletError> {
        self.fixture_funded_account_served(seed, notes, tip_time, |_, _| Ok(Vec::new()))
    }

    /// [`Self::fixture_funded_account`], with the server choosing more of the funding block:
    /// `served` runs once the account exists and before anything is scanned, with the
    /// account's own address, and the transactions it returns are served after the funding
    /// transaction in the same block.
    pub fn fixture_funded_account_served(
        &mut self,
        seed: &UnlockedSeed,
        notes: &[u64],
        tip_time: u64,
        served: impl FnOnce(&Self, orchard::Address) -> Result<Vec<CompactTx>, WalletError>,
    ) -> Result<(), WalletError> {
        let params = self.network.params();
        let from_state = ChainState::empty(
            BlockHeight::from_u32(BIRTHDAY),
            zcash_primitives::block::BlockHash([0u8; 32]),
        );
        let birthday = AccountBirthday::from_parts(from_state.clone(), None);
        self.db
            .create_account("fixture", seed.as_secret(), &birthday, None)
            .map_err(db_err)?;
        let recipient = self
            .db
            .get_unified_full_viewing_keys()
            .map_err(db_err)?
            .into_values()
            .next()
            .and_then(|ufvk| ufvk.orchard().cloned())
            .ok_or(WalletError::NoAccount)?
            .address_at(0u32, Scope::External);

        let mut funding = CompactTx {
            txid: vec![0xf0; 32],
            ..Default::default()
        };
        for (index, value) in notes.iter().enumerate() {
            let index = u8::try_from(index).map_err(|_| db_err("fixture: too many notes"))?;
            funding
                .ironwood_actions
                .push(ironwood_action(index, recipient, *value)?);
        }
        let extra = served(self, recipient)?;
        let extra_actions: usize = extra.iter().map(|tx| tx.ironwood_actions.len()).sum();
        let note_count = u32::try_from(notes.len() + extra_actions)
            .map_err(|_| db_err("fixture: too many notes"))?;
        let mut funding_block = vec![funding];
        funding_block.extend(extra);

        let tip = BIRTHDAY + BLOCKS;
        let mut blocks = Vec::new();
        for height in BIRTHDAY + 1..=tip {
            let age = u64::from(tip - height) * BLOCK_SECS;
            let time = u32::try_from(tip_time.saturating_sub(age))
                .map_err(|_| db_err("fixture: block time out of range"))?;
            blocks.push(CompactBlock {
                height: u64::from(height),
                hash: block_hash(height),
                prev_hash: if height == BIRTHDAY + 1 {
                    vec![0u8; 32]
                } else {
                    block_hash(height - 1)
                },
                time,
                vtx: if height == BIRTHDAY + 1 {
                    funding_block.clone()
                } else {
                    Vec::new()
                },
                chain_metadata: Some(ChainMetadata {
                    sapling_commitment_tree_size: 0,
                    orchard_commitment_tree_size: 0,
                    ironwood_commitment_tree_size: note_count,
                }),
                ..Default::default()
            });
        }

        self.db
            .update_chain_tip(BlockHeight::from_u32(tip))
            .map_err(db_err)?;
        scan_cached_blocks(
            &params,
            &MemBlockCache::from_blocks(blocks),
            &mut self.db,
            BlockHeight::from_u32(BIRTHDAY + 1),
            &from_state,
            BLOCKS as usize,
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// After [`Self::fixture_funded_account`] with the same `notes`: scans one more block, at
    /// the next height and with the header time `time`, that carries the transactions the
    /// closure returns. The closure gets the account's own address.
    pub fn fixture_next_block(
        &mut self,
        notes: &[u64],
        time: u64,
        served: impl FnOnce(orchard::Address) -> Result<Vec<CompactTx>, WalletError>,
    ) -> Result<(), WalletError> {
        let recipient = self
            .db
            .get_unified_full_viewing_keys()
            .map_err(db_err)?
            .into_values()
            .next()
            .and_then(|ufvk| ufvk.orchard().cloned())
            .ok_or(WalletError::NoAccount)?
            .address_at(0u32, Scope::External);
        let tip = BIRTHDAY + BLOCKS;
        let empty = ChainState::empty(
            BlockHeight::from_u32(tip),
            zcash_primitives::block::BlockHash([0u8; 32]),
        );
        // The Ironwood tree as the funding block left it.
        let mut tree = empty.final_ironwood_tree().clone();
        for (index, value) in notes.iter().enumerate() {
            let index = u8::try_from(index).map_err(|_| db_err("fixture: too many notes"))?;
            let cmx = <[u8; 32]>::try_from(ironwood_action(index, recipient, *value)?.cmx)
                .ok()
                .and_then(|b| Option::from(ExtractedNoteCommitment::from_bytes(&b)))
                .ok_or_else(|| db_err("fixture: bad note commitment"))?;
            if !tree.append(orchard::tree::MerkleHashOrchard::from_cmx(&cmx)) {
                return Err(db_err("fixture: tree is full"));
            }
        }
        let tip_hash = <[u8; 32]>::try_from(block_hash(tip))
            .map_err(|_| db_err("fixture: block hash length"))?;
        let from_state = ChainState::new(
            BlockHeight::from_u32(tip),
            zcash_primitives::block::BlockHash(tip_hash),
            empty.final_sapling_tree().clone(),
            empty.final_orchard_tree().clone(),
            tree,
        );
        let vtx = served(recipient)?;
        let actions: usize = vtx.iter().map(|tx| tx.ironwood_actions.len()).sum();
        let block = CompactBlock {
            height: u64::from(tip + 1),
            hash: block_hash(tip + 1),
            prev_hash: block_hash(tip),
            time: u32::try_from(time).map_err(|_| db_err("fixture: block time out of range"))?,
            vtx,
            chain_metadata: Some(ChainMetadata {
                sapling_commitment_tree_size: 0,
                orchard_commitment_tree_size: 0,
                ironwood_commitment_tree_size: u32::try_from(notes.len() + actions)
                    .map_err(|_| db_err("fixture: too many notes"))?,
            }),
            ..Default::default()
        };
        self.db
            .update_chain_tip(BlockHeight::from_u32(tip + 1))
            .map_err(db_err)?;
        scan_cached_blocks(
            &self.network.params(),
            &MemBlockCache::from_blocks(vec![block]),
            &mut self.db,
            BlockHeight::from_u32(tip + 1),
            &from_state,
            1,
        )
        .map_err(db_err)?;
        Ok(())
    }
}
