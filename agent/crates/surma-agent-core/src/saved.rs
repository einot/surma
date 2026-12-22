//! The saved ruleset, `/var/lib/surma/ruleset.bin`, read by the client
//! (docs/linux-agent-security-spec.md §20, §42 Reboots; ADR 0004 D4).

use alloc::vec::Vec;

use surma_ipc::Operation;
use surma_ipc::ruleset;

use crate::MAX_SAVED_RULESET;

/// A saved ruleset whose length and header passed the checks of ADR 0004 D4:
/// the canonical encoding followed by the 64-byte signature. The client does
/// not validate further; the helper verifies everything (§42).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedRuleset {
    file: Vec<u8>,
    header: ruleset::Header,
}

/// What the client found in `ruleset.bin` (ADR 0004 D4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Saved {
    /// No file: leads to `NO_RULESET`.
    Missing,
    /// Any other failure: leads to `RULESET_INVALID`.
    Invalid,
    Present(SavedRuleset),
}

impl SavedRuleset {
    /// Accepts the file only when it is at most `MAX_SAVED_RULESET` and at
    /// least `HEADER_SIZE + SIGNATURE_SIZE` bytes long, its first 46 bytes
    /// pass the header check at `DEFAULT_LIMITS`, and its length is the
    /// header's encoded length plus 64.
    pub fn new(file: Vec<u8>) -> Option<SavedRuleset> {
        let min = ruleset::HEADER_SIZE.checked_add(ruleset::SIGNATURE_SIZE)?;
        if file.len() > MAX_SAVED_RULESET || file.len() < min {
            return None;
        }
        let head = file.get(..ruleset::HEADER_SIZE)?;
        let head: &[u8; ruleset::HEADER_SIZE] = head.try_into().ok()?;
        let mut validator = ruleset::Validator::new(ruleset::DEFAULT_LIMITS);
        let header = validator.header(head).ok()?;
        let signature = u64::try_from(ruleset::SIGNATURE_SIZE).ok()?;
        let expected = header.encoded_len().checked_add(signature)?;
        if u64::try_from(file.len()).ok()? != expected {
            return None;
        }
        Some(SavedRuleset { file, header })
    }

    /// The header's generation.
    pub fn generation(&self) -> u64 {
        self.header.generation
    }

    /// 1 + n_sets + n_elements + n_rules + 1
    pub fn message_count(&self) -> usize {
        let [sets, elements, rules] = self.counts();
        let records = sets.saturating_add(elements).saturating_add(rules);
        records.saturating_add(2)
    }

    /// SyncBegin(header), SyncSet.., SyncElement.., SyncRule.., SyncCommit(signature)
    pub fn message(&self, index: usize) -> Option<(Operation, &[u8])> {
        if index == 0 {
            let header = self.file.get(..ruleset::HEADER_SIZE)?;
            return Some((Operation::SyncBegin, header));
        }
        let [sets, elements, rules] = self.counts();
        let records = [
            (Operation::SyncSet, sets),
            (Operation::SyncElement, elements),
            (Operation::SyncRule, rules),
        ];
        let mut rest = index.checked_sub(1)?;
        let mut offset = ruleset::HEADER_SIZE;
        for (operation, count) in records {
            let size = operation.payload_size();
            if rest < count {
                let start = offset.checked_add(rest.checked_mul(size)?)?;
                let end = start.checked_add(size)?;
                return Some((operation, self.file.get(start..end)?));
            }
            rest = rest.checked_sub(count)?;
            offset = offset.checked_add(count.checked_mul(size)?)?;
        }
        if rest != 0 {
            return None;
        }
        Some((Operation::SyncCommit, self.file.get(offset..)?))
    }

    /// `ruleset::digest` of the canonical part of the file, which a
    /// `CommitResult` must carry (ADR 0004 D7 Checks).
    pub(crate) fn digest(&self) -> Option<[u8; 32]> {
        let len = self.file.len().checked_sub(ruleset::SIGNATURE_SIZE)?;
        Some(ruleset::digest(self.file.get(..len)?))
    }

    /// The numbers of set, element and rule records the header announces.
    fn counts(&self) -> [usize; 3] {
        let header = &self.header;
        let elements = usize::try_from(header.n_elements).unwrap_or(usize::MAX);
        let rules = usize::try_from(header.n_rules).unwrap_or(usize::MAX);
        [usize::from(header.n_sets), elements, rules]
    }
}
