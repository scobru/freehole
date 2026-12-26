//! Wormhole Channel contract on Freenet: decentralized rendezvous & file manifest channel.
//!
//! Parameters: 32-byte Ed25519 verifying (public) key derived deterministically from the
//! mnemonic rendezvous code.
//! State: JSON-encoded ChannelState containing signed manifest & WebRTC signaling fields.
//!
//! Security & Merge laws:
//! - Every present field (manifest, offer, answer, candidates) MUST carry a valid Ed25519
//!   signature under the channel's verifying key.
//! - Timestamps are bounded by MAX_TIMESTAMP_MS to prevent u64::MAX lockout (FH-01).
//! - manifest, offer, and answer each use authenticated Last-Writer-Wins (incoming.ts >= self.ts)
//!   rather than unauthenticated first-writer-wins (FH-02).
//! - candidates: authenticated set-union of ICE candidates.
//! - idempotent, associative, commutative join-semilattice.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use freenet_stdlib::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_STATE_SIZE: usize = 128 * 1024; // 128 KB max for manifest + signaling
pub const MAX_TIMESTAMP_MS: u64 = 10_000_000_000_000; // Year 2286 in epoch ms
pub const MAX_CANDIDATES: usize = 64;
pub const MAX_CANDIDATE_LEN: usize = 512;
pub const MAX_SIGNAL_LEN: usize = 16 * 1024; // 16 KB max per offer/answer SDP

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct ChannelState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sig: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<String>,
    #[serde(default)]
    pub offer_updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer_sig: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(default)]
    pub answer_updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_sig: Option<String>,

    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub candidates: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub candidate_sigs: BTreeMap<String, String>,
}

fn decode_hex_64(hex: &str) -> Result<[u8; 64], ()> {
    let bytes = hex.as_bytes();
    if bytes.len() != 128 {
        return Err(());
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        let hi = match bytes[2 * i] {
            b'0'..=b'9' => bytes[2 * i] - b'0',
            b'a'..=b'f' => bytes[2 * i] - b'a' + 10,
            b'A'..=b'F' => bytes[2 * i] - b'A' + 10,
            _ => return Err(()),
        };
        let lo = match bytes[2 * i + 1] {
            b'0'..=b'9' => bytes[2 * i + 1] - b'0',
            b'a'..=b'f' => bytes[2 * i + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[2 * i + 1] - b'A' + 10,
            _ => return Err(()),
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn verify_field_sig(vk: &VerifyingKey, msg: &[u8], sig_hex: &str) -> Result<(), ()> {
    let sig_bytes = decode_hex_64(sig_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(msg, &sig).map_err(|_| ())
}

fn parse_verifying_key(params: &[u8]) -> Result<VerifyingKey, ()> {
    if params.len() != 32 {
        return Err(());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(params);
    VerifyingKey::from_bytes(&arr).map_err(|_| ())
}

pub fn format_manifest_msg(updated_at: u64, manifest: &str) -> Vec<u8> {
    format!("wormhole-channel-v1:manifest:{updated_at}:{manifest}").into_bytes()
}

pub fn format_offer_msg(offer_updated_at: u64, offer: &str) -> Vec<u8> {
    format!("wormhole-channel-v1:offer:{offer_updated_at}:{offer}").into_bytes()
}

pub fn format_answer_msg(answer_updated_at: u64, answer: &str) -> Vec<u8> {
    format!("wormhole-channel-v1:answer:{answer_updated_at}:{answer}").into_bytes()
}

pub fn format_candidate_msg(candidate: &str) -> Vec<u8> {
    format!("wormhole-channel-v1:candidate:{candidate}").into_bytes()
}

impl ChannelState {
    pub fn validate(&self, vk: &VerifyingKey) -> Result<(), ()> {
        if self.updated_at > MAX_TIMESTAMP_MS
            || self.offer_updated_at > MAX_TIMESTAMP_MS
            || self.answer_updated_at > MAX_TIMESTAMP_MS
        {
            return Err(());
        }

        match (&self.manifest, &self.manifest_sig) {
            (Some(m), Some(sig)) => {
                let msg = format_manifest_msg(self.updated_at, m);
                verify_field_sig(vk, &msg, sig)?;
            }
            (Some(_), None) => return Err(()),
            (None, Some(_)) => return Err(()),
            (None, None) => {
                if self.updated_at != 0 {
                    return Err(());
                }
            }
        }

        match (&self.offer, &self.offer_sig) {
            (Some(o), Some(sig)) => {
                if o.len() > MAX_SIGNAL_LEN {
                    return Err(());
                }
                let msg = format_offer_msg(self.offer_updated_at, o);
                verify_field_sig(vk, &msg, sig)?;
            }
            (Some(_), None) => return Err(()),
            (None, Some(_)) => return Err(()),
            (None, None) => {
                if self.offer_updated_at != 0 {
                    return Err(());
                }
            }
        }

        match (&self.answer, &self.answer_sig) {
            (Some(a), Some(sig)) => {
                if a.len() > MAX_SIGNAL_LEN {
                    return Err(());
                }
                let msg = format_answer_msg(self.answer_updated_at, a);
                verify_field_sig(vk, &msg, sig)?;
            }
            (Some(_), None) => return Err(()),
            (None, Some(_)) => return Err(()),
            (None, None) => {
                if self.answer_updated_at != 0 {
                    return Err(());
                }
            }
        }

        if self.candidates.len() > MAX_CANDIDATES {
            return Err(());
        }
        if self.candidate_sigs.len() != self.candidates.len() {
            return Err(());
        }
        for c in &self.candidates {
            if c.len() > MAX_CANDIDATE_LEN {
                return Err(());
            }
            let sig = self.candidate_sigs.get(c).ok_or(())?;
            let msg = format_candidate_msg(c);
            verify_field_sig(vk, &msg, sig)?;
        }

        Ok(())
    }

    pub fn merge_with(&mut self, inc: ChannelState) {
        if let Some(m) = inc.manifest {
            if self.manifest.is_none() || inc.updated_at >= self.updated_at {
                self.manifest = Some(m);
                self.updated_at = inc.updated_at;
                self.manifest_sig = inc.manifest_sig;
            }
        }
        if let Some(o) = inc.offer {
            if self.offer.is_none() || inc.offer_updated_at >= self.offer_updated_at {
                self.offer = Some(o);
                self.offer_updated_at = inc.offer_updated_at;
                self.offer_sig = inc.offer_sig;
            }
        }
        if let Some(a) = inc.answer {
            if self.answer.is_none() || inc.answer_updated_at >= self.answer_updated_at {
                self.answer = Some(a);
                self.answer_updated_at = inc.answer_updated_at;
                self.answer_sig = inc.answer_sig;
            }
        }
        for c in inc.candidates {
            if let Some(sig) = inc.candidate_sigs.get(&c) {
                self.candidates.insert(c.clone());
                self.candidate_sigs.insert(c, sig.clone());
            }
        }
        while self.candidates.len() > MAX_CANDIDATES {
            if let Some(evicted) = self.candidates.pop_first() {
                self.candidate_sigs.remove(&evicted);
            } else {
                break;
            }
        }
    }
}

fn digest16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&blake3::hash(bytes).as_bytes()[..16]);
    out
}

pub struct WormholeChannelContract;

#[contract]
impl ContractInterface for WormholeChannelContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let vk = match parse_verifying_key(parameters.as_ref()) {
            Ok(vk) => vk,
            Err(_) => return Ok(ValidateResult::Invalid),
        };
        let s = state.as_ref();
        if s.is_empty() || s.len() > MAX_STATE_SIZE {
            return Ok(ValidateResult::Invalid);
        }
        let parsed: ChannelState = match serde_json::from_slice(s) {
            Ok(st) => st,
            Err(_) => return Ok(ValidateResult::Invalid),
        };
        if parsed.validate(&vk).is_err() {
            return Ok(ValidateResult::Invalid);
        }
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let vk = parse_verifying_key(parameters.as_ref())
            .map_err(|_| ContractError::InvalidUpdate)?;

        let mut current: ChannelState = if state.as_ref().is_empty() {
            ChannelState::default()
        } else {
            let st: ChannelState = serde_json::from_slice(state.as_ref())
                .map_err(|_| ContractError::InvalidUpdate)?;
            st.validate(&vk).map_err(|_| ContractError::InvalidUpdate)?;
            st
        };

        for item in data {
            let bytes = match item {
                UpdateData::State(s) => s.as_ref().to_vec(),
                UpdateData::Delta(d) => d.as_ref().to_vec(),
                UpdateData::StateAndDelta { delta, .. } => delta.as_ref().to_vec(),
                _ => continue,
            };
            if bytes.is_empty() || bytes.len() > MAX_STATE_SIZE {
                return Err(ContractError::InvalidUpdate);
            }
            let incoming: ChannelState = serde_json::from_slice(&bytes)
                .map_err(|_| ContractError::InvalidUpdate)?;
            incoming
                .validate(&vk)
                .map_err(|_| ContractError::InvalidUpdate)?;
            current.merge_with(incoming);
        }

        let new_bytes = serde_json::to_vec(&current).map_err(|_| ContractError::InvalidUpdate)?;
        if new_bytes.len() > MAX_STATE_SIZE {
            return Err(ContractError::InvalidUpdate);
        }
        Ok(UpdateModification::valid(State::from(new_bytes)))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let d = digest16(state.as_ref());
        Ok(StateSummary::from(d.to_vec()))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let s = state.as_ref();
        let current_digest = digest16(s);
        if summary.as_ref() == current_digest.as_slice() {
            // Already converged: return empty delta as required by Freenet
            Ok(StateDelta::from(vec![]))
        } else {
            Ok(StateDelta::from(s.to_vec()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn test_keypair(seed_byte: u8) -> (SigningKey, Vec<u8>) {
        let sk = SigningKey::from_bytes(&[seed_byte; 32]);
        let pk = sk.verifying_key().to_bytes().to_vec();
        (sk, pk)
    }

    fn sign_manifest(sk: &SigningKey, updated_at: u64, manifest: &str) -> String {
        to_hex(&sk.sign(&format_manifest_msg(updated_at, manifest)).to_bytes())
    }

    fn sign_offer(sk: &SigningKey, offer_updated_at: u64, offer: &str) -> String {
        to_hex(&sk.sign(&format_offer_msg(offer_updated_at, offer)).to_bytes())
    }

    fn sign_answer(sk: &SigningKey, answer_updated_at: u64, answer: &str) -> String {
        to_hex(&sk.sign(&format_answer_msg(answer_updated_at, answer)).to_bytes())
    }

    fn sign_candidate(sk: &SigningKey, candidate: &str) -> String {
        to_hex(&sk.sign(&format_candidate_msg(candidate)).to_bytes())
    }

    #[test]
    fn test_semilattice_merge_authenticated() {
        let (sk, pk) = test_keypair(7);
        let vk = parse_verifying_key(&pk).unwrap();

        let mut s1 = ChannelState {
            manifest: Some("enc_manifest_1".into()),
            updated_at: 100,
            manifest_sig: Some(sign_manifest(&sk, 100, "enc_manifest_1")),
            offer: Some("sdp_offer".into()),
            offer_updated_at: 100,
            offer_sig: Some(sign_offer(&sk, 100, "sdp_offer")),
            candidates: BTreeSet::from(["cand1".into()]),
            candidate_sigs: BTreeMap::from([("cand1".into(), sign_candidate(&sk, "cand1"))]),
            ..Default::default()
        };
        assert!(s1.validate(&vk).is_ok());

        let s2 = ChannelState {
            answer: Some("sdp_answer".into()),
            answer_updated_at: 105,
            answer_sig: Some(sign_answer(&sk, 105, "sdp_answer")),
            candidates: BTreeSet::from(["cand2".into()]),
            candidate_sigs: BTreeMap::from([("cand2".into(), sign_candidate(&sk, "cand2"))]),
            ..Default::default()
        };
        assert!(s2.validate(&vk).is_ok());

        s1.merge_with(s2.clone());
        assert!(s1.validate(&vk).is_ok());

        assert_eq!(s1.manifest.as_deref(), Some("enc_manifest_1"));
        assert_eq!(s1.offer.as_deref(), Some("sdp_offer"));
        assert_eq!(s1.answer.as_deref(), Some("sdp_answer"));
        assert_eq!(s1.candidates.len(), 2);
        assert_eq!(s1.updated_at, 100);
        assert_eq!(s1.answer_updated_at, 105);

        // Idempotency
        let copy = s1.clone();
        s1.merge_with(s2);
        assert_eq!(s1, copy);
    }

    #[test]
    fn test_fh01_rejects_unauthenticated_and_u64_max() {
        let (sk, pk) = test_keypair(42);
        let (attacker_sk, _) = test_keypair(99);

        // 1. Unauthenticated u64::MAX update is rejected
        let unauth_attack = serde_json::to_vec(&ChannelState {
            manifest: Some("attacker".into()),
            updated_at: u64::MAX,
            ..Default::default()
        })
        .unwrap();

        let res = WormholeChannelContract::update_state(
            Parameters::from(pk.clone()),
            State::from(b"{}".to_vec()),
            vec![UpdateData::Delta(StateDelta::from(unauth_attack.clone()))],
        );
        assert!(res.is_err(), "Unauthenticated update must be rejected");

        // 2. Wrong-key update is rejected
        let wrong_key_attack = serde_json::to_vec(&ChannelState {
            manifest: Some("attacker".into()),
            updated_at: 1700000000000,
            manifest_sig: Some(sign_manifest(&attacker_sk, 1700000000000, "attacker")),
            ..Default::default()
        })
        .unwrap();
        let res = WormholeChannelContract::update_state(
            Parameters::from(pk.clone()),
            State::from(b"{}".to_vec()),
            vec![UpdateData::Delta(StateDelta::from(wrong_key_attack))],
        );
        assert!(res.is_err(), "Wrong-key update must be rejected");

        // 3. Even if signed, u64::MAX timestamp is rejected
        let max_ts_state = serde_json::to_vec(&ChannelState {
            manifest: Some("attacker".into()),
            updated_at: u64::MAX,
            manifest_sig: Some(sign_manifest(&sk, u64::MAX, "attacker")),
            ..Default::default()
        })
        .unwrap();
        let val = WormholeChannelContract::validate_state(
            Parameters::from(pk.clone()),
            State::from(max_ts_state),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(val, ValidateResult::Invalid, "u64::MAX timestamp must be invalid");
    }

    #[test]
    fn test_fh02_rejects_unauthenticated_offer_answer_and_allows_newer_timestamp() {
        let (sk, pk) = test_keypair(13);

        // Unauthenticated offer/answer must be rejected
        let attacker_delta = serde_json::to_vec(&ChannelState {
            offer: Some("attacker-offer".into()),
            answer: Some("attacker-answer".into()),
            ..Default::default()
        })
        .unwrap();
        let res = WormholeChannelContract::update_state(
            Parameters::from(pk.clone()),
            State::from(b"{}".to_vec()),
            vec![UpdateData::Delta(StateDelta::from(attacker_delta))],
        );
        assert!(res.is_err(), "Unauthenticated offer/answer must be rejected");

        // Authenticated offer/answer at t=1000 can be updated at t=2000 (not permanently pinned)
        let s1 = serde_json::to_vec(&ChannelState {
            offer: Some("offer-1".into()),
            offer_updated_at: 1000,
            offer_sig: Some(sign_offer(&sk, 1000, "offer-1")),
            answer: Some("answer-1".into()),
            answer_updated_at: 1000,
            answer_sig: Some(sign_answer(&sk, 1000, "answer-1")),
            ..Default::default()
        })
        .unwrap();
        let mod1 = WormholeChannelContract::update_state(
            Parameters::from(pk.clone()),
            State::from(b"{}".to_vec()),
            vec![UpdateData::Delta(StateDelta::from(s1))],
        )
        .unwrap();
        let st1 = mod1.new_state.unwrap();

        let s2 = serde_json::to_vec(&ChannelState {
            offer: Some("offer-2".into()),
            offer_updated_at: 2000,
            offer_sig: Some(sign_offer(&sk, 2000, "offer-2")),
            answer: Some("answer-2".into()),
            answer_updated_at: 2000,
            answer_sig: Some(sign_answer(&sk, 2000, "answer-2")),
            ..Default::default()
        })
        .unwrap();
        let mod2 = WormholeChannelContract::update_state(
            Parameters::from(pk),
            st1,
            vec![UpdateData::Delta(StateDelta::from(s2))],
        )
        .unwrap();
        let merged: ChannelState =
            serde_json::from_slice(mod2.new_state.unwrap().as_ref()).unwrap();
        assert_eq!(merged.offer.as_deref(), Some("offer-2"));
        assert_eq!(merged.answer.as_deref(), Some("answer-2"));
    }

    #[test]
    fn test_fh03_candidates_capped_and_manifest_reserved() {
        let (sk, pk) = test_keypair(55);

        // 1. Unauthenticated candidate bloat is rejected
        let mut unauth = ChannelState::default();
        for i in 0..100 {
            unauth.candidates.insert(format!("attacker-cand-{i:04}"));
        }
        let res = WormholeChannelContract::update_state(
            Parameters::from(pk.clone()),
            State::from(b"{}".to_vec()),
            vec![UpdateData::Delta(StateDelta::from(
                serde_json::to_vec(&unauth).unwrap(),
            ))],
        );
        assert!(res.is_err(), "Unauthenticated candidates must be rejected");

        // 2. Even an authenticated writer cannot exceed MAX_CANDIDATES or block manifest updates
        let mut batch1 = ChannelState::default();
        for i in 0..MAX_CANDIDATES {
            let c = format!("cand-a-{i:04}");
            batch1.candidate_sigs.insert(c.clone(), sign_candidate(&sk, &c));
            batch1.candidates.insert(c);
        }
        let mod1 = WormholeChannelContract::update_state(
            Parameters::from(pk.clone()),
            State::from(b"{}".to_vec()),
            vec![UpdateData::Delta(StateDelta::from(
                serde_json::to_vec(&batch1).unwrap(),
            ))],
        )
        .unwrap();

        // Add more candidates + a 1KB manifest; merge must evict to MAX_CANDIDATES and accept manifest
        let mut batch2 = ChannelState {
            manifest: Some("x".repeat(1024)),
            updated_at: 1700000002000,
            manifest_sig: Some(sign_manifest(&sk, 1700000002000, &"x".repeat(1024))),
            ..Default::default()
        };
        for i in 0..10 {
            let c = format!("cand-z-{i:04}");
            batch2.candidate_sigs.insert(c.clone(), sign_candidate(&sk, &c));
            batch2.candidates.insert(c);
        }
        let mod2 = WormholeChannelContract::update_state(
            Parameters::from(pk),
            mod1.new_state.unwrap(),
            vec![UpdateData::Delta(StateDelta::from(
                serde_json::to_vec(&batch2).unwrap(),
            ))],
        )
        .unwrap();
        let merged: ChannelState =
            serde_json::from_slice(mod2.new_state.unwrap().as_ref()).unwrap();
        assert_eq!(merged.candidates.len(), MAX_CANDIDATES);
        assert_eq!(merged.candidate_sigs.len(), MAX_CANDIDATES);
        assert_eq!(merged.manifest.as_deref().map(str::len), Some(1024));
    }

    #[test]
    fn test_delta_empty_when_summary_matches() {
        let s = serde_json::to_vec(&ChannelState::default()).unwrap();

        let sum = WormholeChannelContract::summarize_state(
            Parameters::from(vec![0u8; 32]),
            State::from(s.clone()),
        )
        .unwrap();

        let delta = WormholeChannelContract::get_state_delta(
            Parameters::from(vec![0u8; 32]),
            State::from(s),
            sum,
        )
        .unwrap();

        assert!(delta.as_ref().is_empty());
    }
}
