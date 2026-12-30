// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
use anyhow::{anyhow, Result};

mod xed;
use jni::objects::{JByteArray, JClass, JObject, JObjectArray};
use jni::sys::{jbyteArray, jint, jobjectArray};
use jni::JNIEnv;
use mls_rs::client_builder::MlsConfig;
use mls_rs::group::mls_rules::{CommitOptions, DefaultMlsRules};
use mls_rs::group::{ProposalSender, ReceivedMessage};
use mls_rs::group::proposal::{CustomProposal, ProposalType};
use mls_rs::identity::SigningIdentity;
use mls_rs::storage_provider::in_memory::{InMemoryGroupStateStorage, InMemoryKeyPackageStorage};
use mls_rs::extension::ExtensionType;
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Extension, ExtensionList, Group, GroupStateStorage, KeyPackage, MlsMessage, WireFormat};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use mls_rs_crypto_rustcrypto::x509::{X509Reader, X509Validator};
use mls_rs_identity_x509::{CertificateChain, DerCertificate, SubjectIdentityExtractor, X509CredentialValidator, X509IdentityProvider};
use mls_rs_core::crypto::SignatureSecretKey;
use mls_rs_core::group::{EpochRecord, GroupState};
use mls_rs_core::key_package::KeyPackageData;
use mls_rs::time::MlsTime;
use mls_rs_codec::{MlsDecode, MlsEncode};
use der::{Decode, Encode};
use p256::pkcs8::DecodePrivateKey;
use p256::ecdsa::SigningKey;
use x509_cert::Certificate;
use zeroize::Zeroizing;

const SUITE: CipherSuite = CipherSuite::P256_AES128;
const MAGIC: &[u8; 5] = b"MLSR1";
const EXT: &[u8; 4] = b"MPE1";
const RET: usize = 3;
const HMAX: usize = RET + 1;
pub const JNI_OPS: &str = "1 key_package: common -> state,key_package; 2 create: common,era_u32_optional -> state,group_id,epoch,authenticator; 3 add: common,group_id,key_package,aad -> state,commit,welcome_pack,pre_epoch,authenticator,roster; 4 accept: common,group_id -> state,epoch,authenticator,roster; 5 join: common,welcome -> state,group_id,epoch,authenticator,roster; 6 encrypt: common,group_id,aad,payload -> state,ciphertext,aad,generation,epoch,authenticator; 7 receive: common,group_id_or_empty,message -> state,kind,payload,aad,sender_index,sender_identity,generation,message_epoch,message_authenticator,current_epoch,message_roster,group_id_only_when_input_group_id_is_empty; 8 status: common,group_id -> state,epoch,authenticator,next_generation,roster; 9 export: common,group_id,label,context,length_u32 -> state,secret,epoch; 10 group_info: common,group_id -> state,signed_group_info,ratchet_tree,epoch,authenticator; 11 add_tree: common,group_id,key_package,aad -> state,commit,welcome_pack,ratchet_tree,pre_epoch,authenticator,roster; 12 join_tree: common,welcome,ratchet_tree -> state,group_id,epoch,authenticator,roster; 13 add_many_tree: common,group_id,packed_key_packages,aad -> pending_state,commit,welcome_pack,ratchet_tree,pre_epoch,post_epoch; 14 remove: common,group_id,member_index_u32,aad -> pending_state,commit,pre_epoch,post_epoch; 15 group_controls: common,group_id -> state,era_u32_or_empty,end_mls_present_u8; 16 import_key_package: common,raw_key_package,hpke_init_private_key,leaf_hpke_private_key,expiration_u64 -> state,key_package_ref; 17 sign_proposal: common,group_id,proposal_type_u16,proposal_data,aad -> unchanged_state,public_message,epoch,authenticator. Op 17 signs one custom proposal as a PublicMessage for RCC.16 signed messages, then drops it from the proposal cache, so the stored group state stays as it was. Op 7 reads the group id from the message when the group id field is empty. Ops 11 to 13 carry the ratchet tree out of band, and their Welcome omits the ratchet-tree extension. Ops 13 and 14 return the pre-commit epoch and its successor. Call op 4 to accept the pending commit and read the post-commit authenticator. All fields are byte arrays. Common fields are state, packed_leaf_first_DER_chain, signer_PKCS8, packed_trust_root_DERs, and time_u64_big_endian. Packed lists use u32 count then repeated u32 length and bytes. Sender identity is index_u32, packed_chain, SPKI_DER. Roster uses a packed list of those identities. MLSR1 keeps its existing prefix and base fields, then adds an optional MPE1 extension. 18 xeddsa_verify: public_key,message,signature -> ok_u8 (no common fields).";

type Idp = X509IdentityProvider<SubjectIdentityExtractor<X509Reader>, X509Validator>;
type Hist = Vec<(Vec<u8>, Vec<EpochMeta>)>;

#[derive(Clone)]
struct EpochMeta {
    epoch: u64,
    auth: Vec<u8>,
    roster: Vec<u8>,
}

fn put(dst: &mut Vec<u8>, src: &[u8]) -> Result<()> {
    let len = u32::try_from(src.len())?;
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(src);
    Ok(())
}

fn take(src: &mut &[u8]) -> Result<Vec<u8>> {
    let hdr: [u8; 4] = src.get(..4).ok_or_else(|| anyhow!("truncated length"))?.try_into()?;
    *src = &src[4..];
    let len = u32::from_be_bytes(hdr) as usize;
    let out = src.get(..len).ok_or_else(|| anyhow!("truncated field"))?.to_vec();
    *src = &src[len..];
    Ok(out)
}

fn get32(src: &mut &[u8]) -> Result<u32> {
    let raw: [u8; 4] = src.get(..4).ok_or_else(|| anyhow!("truncated u32"))?.try_into()?;
    *src = &src[4..];
    Ok(u32::from_be_bytes(raw))
}

fn get64(src: &mut &[u8]) -> Result<u64> {
    let raw: [u8; 8] = src.get(..8).ok_or_else(|| anyhow!("truncated u64"))?.try_into()?;
    *src = &src[8..];
    Ok(u64::from_be_bytes(raw))
}

fn pack(vals: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let count = u32::try_from(vals.len())?;
    out.extend_from_slice(&count.to_be_bytes());
    for val in vals {
        put(&mut out, val)?;
    }
    Ok(out)
}

fn unpack(src: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut rest = src;
    let hdr: [u8; 4] = rest.get(..4).ok_or_else(|| anyhow!("truncated list"))?.try_into()?;
    rest = &rest[4..];
    let count = u32::from_be_bytes(hdr) as usize;
    if count > rest.len() / 4 {
        return Err(anyhow!("invalid list count"));
    }
    let mut vals = Vec::with_capacity(count);
    for _ in 0..count {
        vals.push(take(&mut rest)?);
    }
    if !rest.is_empty() {
        return Err(anyhow!("trailing list bytes"));
    }
    Ok(vals)
}

fn enc_state(kps: &InMemoryKeyPackageStorage, gss: &InMemoryGroupStateStorage, hist: &Hist) -> Result<Vec<u8>> {
    let mut out = MAGIC.to_vec();
    let vals = kps.key_packages();
    out.extend_from_slice(&u32::try_from(vals.len())?.to_be_bytes());
    for (id, data) in vals {
        put(&mut out, &id)?;
        put(&mut out, &data.mls_encode_to_vec()?)?;
    }
    let ids = gss.stored_groups();
    out.extend_from_slice(&u32::try_from(ids.len())?.to_be_bytes());
    for id in &ids {
        let data = gss.state(id)?.ok_or_else(|| anyhow!("missing stored group state"))?;
        put(&mut out, id)?;
        put(&mut out, &data)?;
    }
    out.extend_from_slice(EXT);
    out.extend_from_slice(&u32::try_from(ids.len())?.to_be_bytes());
    for id in ids {
        put(&mut out, &id)?;
        let mut epochs = Vec::new();
        if let Some(max) = gss.max_epoch_id(&id)? {
            let first = max.saturating_sub((RET - 1) as u64);
            for epoch in first..=max {
                if let Some(data) = gss.epoch(&id, epoch)? {
                    epochs.push((epoch, data.to_vec()));
                }
            }
        }
        out.extend_from_slice(&u32::try_from(epochs.len())?.to_be_bytes());
        for (epoch, data) in epochs {
            out.extend_from_slice(&epoch.to_be_bytes());
            put(&mut out, &data)?;
        }
        let entries = hist.iter().find(|(gid, _)| *gid == id).map(|(_, entries)| entries.as_slice()).unwrap_or(&[]);
        out.extend_from_slice(&u32::try_from(entries.len())?.to_be_bytes());
        for entry in entries {
            out.extend_from_slice(&entry.epoch.to_be_bytes());
            put(&mut out, &entry.auth)?;
            put(&mut out, &entry.roster)?;
        }
    }
    Ok(out)
}

fn dec_state(raw: &[u8]) -> Result<(InMemoryKeyPackageStorage, InMemoryGroupStateStorage, Hist)> {
    let kp = InMemoryKeyPackageStorage::new();
    let mut gs = InMemoryGroupStateStorage::new().with_max_epoch_retention(RET)?;
    let mut hist = Vec::new();
    if raw.is_empty() {
        return Ok((kp, gs, hist));
    }
    if raw.get(..MAGIC.len()) != Some(MAGIC) {
        return Err(anyhow!("invalid MLS state header"));
    }
    let mut rest = &raw[MAGIC.len()..];
    let n = get32(&mut rest)? as usize;
    if n > rest.len() / 8 {
        return Err(anyhow!("invalid key package count"));
    }
    for _ in 0..n {
        let id = take(&mut rest)?;
        let bytes = take(&mut rest)?;
        kp.insert(id, KeyPackageData::mls_decode_exhaustive(&bytes)?);
    }
    let n = get32(&mut rest)? as usize;
    if n > rest.len() / 8 {
        return Err(anyhow!("invalid group count"));
    }
    let mut states = Vec::with_capacity(n);
    for _ in 0..n {
        states.push((take(&mut rest)?, take(&mut rest)?));
    }
    let mut extras = Vec::new();
    if !rest.is_empty() {
        if rest.get(..EXT.len()) != Some(EXT) {
            return Err(anyhow!("invalid MLS state extension"));
        }
        rest = &rest[EXT.len()..];
        let n = get32(&mut rest)? as usize;
        if n > rest.len() / 12 {
            return Err(anyhow!("invalid extension group count"));
        }
        for _ in 0..n {
            let id = take(&mut rest)?;
            let ec = get32(&mut rest)? as usize;
            if ec > rest.len() / 12 {
                return Err(anyhow!("invalid prior epoch count"));
            }
            let mut epochs = Vec::with_capacity(ec);
            for _ in 0..ec {
                epochs.push(EpochRecord::new(get64(&mut rest)?, Zeroizing::new(take(&mut rest)?)));
            }
            let mc = get32(&mut rest)? as usize;
            if mc > rest.len() / 16 {
                return Err(anyhow!("invalid epoch metadata count"));
            }
            let mut entries = Vec::with_capacity(mc);
            for _ in 0..mc {
                entries.push(EpochMeta { epoch: get64(&mut rest)?, auth: take(&mut rest)?, roster: take(&mut rest)? });
            }
            if extras.iter().any(|(other, _, _): &(Vec<u8>, Vec<EpochRecord>, Vec<EpochMeta>)| other == &id) {
                return Err(anyhow!("duplicate MLS extension group"));
            }
            extras.push((id, epochs, entries));
        }
    }
    if !rest.is_empty() {
        return Err(anyhow!("trailing MLS state bytes"));
    }
    for (id, data) in states {
        let mut epochs = Vec::new();
        if let Some((_, stored, entries)) = extras.iter().find(|(gid, _, _)| gid == &id) {
            epochs = stored.clone();
            hist.push((id.clone(), entries.clone()));
        }
        gs.write(GroupState { id, data: Zeroizing::new(data) }, epochs, Vec::new())?;
    }
    if extras.iter().any(|(id, _, _)| !hist.iter().any(|(gid, _)| gid == id)) {
        return Err(anyhow!("MLS extension names an unknown group"));
    }
    Ok((kp, gs, hist))
}

fn mkid(chain: &[Vec<u8>], roots: &[Vec<u8>], pkcs8: &[u8], now: u64) -> Result<(Idp, SigningIdentity, SignatureSecretKey)> {
    let chn: CertificateChain = chain.iter().cloned().map(DerCertificate::from).collect();
    let rt = roots.iter().cloned().map(DerCertificate::from).collect();
    let vld = X509Validator::new(rt)?;
    let tm = MlsTime::from(now);
    let pubkey = X509CredentialValidator::validate_chain(&vld, &chn, Some(tm))?;
    let pkey = SigningKey::from_pkcs8_der(pkcs8)?;
    let sk: SignatureSecretKey = pkey.to_bytes().to_vec().into();
    let cp = RustCryptoProvider::with_enabled_cipher_suites(vec![SUITE]);
    let cs = cp.cipher_suite_provider(SUITE).ok_or_else(|| anyhow!("suite 2 unavailable"))?;
    let derived = cs.signature_key_derive_public(&sk)?;
    if pubkey != derived {
        return Err(anyhow!("certificate and PKCS#8 signer do not match"));
    }
    let si = SigningIdentity::new(chn.into_credential(), pubkey);
    let idp = X509IdentityProvider::new(SubjectIdentityExtractor::new(X509Reader::new()), vld);
    Ok((idp, si, sk))
}

fn mkcl(chain: &[Vec<u8>], roots: &[Vec<u8>], pkcs8: &[u8], now: u64, kp: InMemoryKeyPackageStorage, gs: InMemoryGroupStateStorage, tree_ext: bool) -> Result<Client<impl MlsConfig>> {
    let (idp, si, sk) = mkid(chain, roots, pkcs8, now)?;
    let cp = RustCryptoProvider::with_enabled_cipher_suites(vec![SUITE]);
    let cl = Client::builder()
        .crypto_provider(cp)
        .identity_provider(idp)
        .key_package_repo(kp)
        .group_state_storage(gs)
        .extension_types([0xF001, 0xF002, 0xF003, 0xF004, 0xF005, 0xF006, 0xF007, 0xE000].into_iter().chain(0xF010..=0xF030).map(ExtensionType::new))
        .custom_proposal_types([0xF001, 0xF003, 0xF004].into_iter().chain(0xF010..=0xF018).map(ProposalType::new))
        .signing_identity(si, sk, SUITE)
        .mls_rules(DefaultMlsRules::new().with_commit_options(CommitOptions::new().with_ratchet_tree_extension(tree_ext)))
        .build();
    Ok(cl)
}

fn now_val(raw: &[u8]) -> Result<u64> {
    let bytes: [u8; 8] = raw.try_into().map_err(|_| anyhow!("time must be eight bytes"))?;
    Ok(u64::from_be_bytes(bytes))
}

fn msg(raw: &[u8]) -> Result<MlsMessage> {
    MlsMessage::from_bytes(raw).map_err(Into::into)
}

fn one(raw: &[u8]) -> Result<MlsMessage> {
    let mut rd = raw;
    match Vec::<MlsMessage>::mls_decode(&mut rd) {
        Ok(mut list) if rd.is_empty() => {
            if list.len() != 1 { return Err(anyhow!("commit list holds {} messages", list.len())); }
            Ok(list.remove(0))
        }
        _ => msg(raw),
    }
}

fn remember<C: MlsConfig>(hist: &mut Hist, gs: &Group<C>) -> Result<()> {
    let gid = gs.group_id().to_vec();
    let meta = EpochMeta {
        epoch: gs.current_epoch(),
        auth: gs.epoch_authenticator()?.as_ref().to_vec(),
        roster: roster(gs)?,
    };
    let entries = match hist.iter_mut().find(|(id, _)| id == &gid) {
        Some((_, entries)) => entries,
        None => {
            hist.push((gid.clone(), Vec::new()));
            &mut hist.last_mut().ok_or_else(|| anyhow!("MLS history insert failed"))?.1
        }
    };
    if let Some(old) = entries.iter_mut().find(|old| old.epoch == meta.epoch) {
        *old = meta;
    } else {
        entries.push(meta);
        entries.sort_by_key(|entry| entry.epoch);
    }
    if entries.len() > HMAX {
        entries.drain(..entries.len() - HMAX);
    }
    Ok(())
}

fn hist_get(hist: &Hist, gid: &[u8], epoch: u64) -> Option<EpochMeta> {
    hist.iter().find(|(id, _)| id.as_slice() == gid)
        .and_then(|(_, entries)| entries.iter().find(|meta| meta.epoch == epoch))
        .cloned()
}

fn sender_at(roster_data: &[u8], ix: u32) -> Result<Vec<u8>> {
    for entry in unpack(roster_data)? {
        let fields = unpack(&entry)?;
        if fields.len() != 3 || fields[0].len() != 4 {
            return Err(anyhow!("invalid MLS roster entry"));
        }
        if u32::from_be_bytes(fields[0].as_slice().try_into()?) == ix {
            return Ok(entry);
        }
    }
    Err(anyhow!("sender index is absent from its message epoch roster"))
}

fn save<C: MlsConfig>(gs: &mut Group<C>, kp: &InMemoryKeyPackageStorage, st: &InMemoryGroupStateStorage, hist: &mut Hist) -> Result<Vec<u8>> {
    gs.write_to_storage()?;
    remember(hist, gs)?;
    enc_state(kp, st, hist)
}

fn certs(si: &SigningIdentity) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let chain = si.credential.as_x509().ok_or_else(|| anyhow!("MLS roster credential is not X.509"))?;
    let certs = chain.iter().map(|cert| cert.as_ref().to_vec()).collect::<Vec<_>>();
    let leaf = chain.leaf().ok_or_else(|| anyhow!("MLS X.509 chain has no leaf"))?;
    let cert = Certificate::from_der(leaf.as_ref())?;
    let spki = cert.tbs_certificate.subject_public_key_info.to_der()?;
    Ok((certs, spki))
}

fn roster<C: MlsConfig>(gs: &Group<C>) -> Result<Vec<u8>> {
    let vals = gs.roster().members().iter().map(|mem| {
        let (chain, spki) = certs(&mem.signing_identity)?;
        pack(&[mem.index.to_be_bytes().to_vec(), pack(&chain)?, spki])
    }).collect::<Result<Vec<_>>>()?;
    pack(&vals)
}

fn call_op(op: i32, input: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    // Messages (fork): op 18 checks an XEdDSA signature; it needs no state
    if op == 18 {
        if input.len() != 3 { return Err(anyhow!("xeddsa check expects public key, message and signature")); }
        return Ok(vec![vec![xed::verify(&input[0], &input[1], &input[2]) as u8]]);
    }
    if input.len() < 5 {
        return Err(anyhow!("call needs state, credential chain, signer, trust roots, and time"));
    }
    let (kp, store, mut hist) = dec_state(&input[0])?;
    let chain = unpack(&input[1])?;
    let roots = unpack(&input[3])?;
    let now = now_val(&input[4])?;
    let cl = mkcl(&chain, &roots, &input[2], now, kp.clone(), store.clone(), op != 11 && op != 13)?;
    let tm = MlsTime::from(now);
    let out = match op {
        1 => {
            if input.len() != 5 { return Err(anyhow!("key package expects common fields only")); }
            let kpmsg = cl.generate_key_package_message(Default::default(), Default::default(), Some(tm))?;
            vec![enc_state(&kp, &store, &hist)?, kpmsg.to_bytes()?]
        }
        2 => {
            if input.len() < 5 || input.len() > 7 { return Err(anyhow!("create expects common fields, optional era and optional group id")); }
            let mut exts = ExtensionList::new();
            if input.len() >= 6 && !input[5].is_empty() {
                if input[5].len() != 4 { return Err(anyhow!("era must be four bytes")); }
                exts.set(Extension::new(ExtensionType::new(0xF001), input[5].clone()));
            }
            let mut gs = if input.len() == 7 {
                std::str::from_utf8(&input[6]).map_err(|_| anyhow!("group id is not UTF-8"))?;
                if input[6].is_empty() { return Err(anyhow!("group id is empty")); }
                store.delete_group(&input[6]);
                hist.retain(|(id, _)| id != &input[6]);
                cl.create_group_with_id(input[6].clone(), exts, Default::default(), Some(tm))?
            } else {
                cl.create_group(exts, Default::default(), Some(tm))?
            };
            let gid = gs.group_id().to_vec();
            let ep = gs.current_epoch().to_be_bytes().to_vec();
            let auth = gs.epoch_authenticator()?.as_ref().to_vec();
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, gid, ep, auth]
        }
        3 => {
            if input.len() != 8 { return Err(anyhow!("add expects group id, key package, and authenticated data")); }
            let gid = &input[5];
            let mut gs = cl.load_group(gid)?;
            let kpm = msg(&input[6])?;
            let data = input[7].clone();
            let built = gs.commit_builder().add_member(kpm)?.authenticated_data(data).build()?;
            let commit = built.commit_message.to_bytes()?;
            let welcomes = built.welcome_messages.iter().map(MlsMessage::to_bytes).collect::<std::result::Result<Vec<_>, _>>()?;
            let packed = pack(&welcomes)?;
            let ep = gs.current_epoch().to_be_bytes().to_vec();
            let auth = gs.epoch_authenticator()?.as_ref().to_vec();
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, commit, packed, ep, auth, roster(&gs)?]
        }
        4 => {
            if input.len() != 6 { return Err(anyhow!("accept expects group id")); }
            let mut gs = cl.load_group(&input[5])?;
            gs.apply_pending_commit()?;
            let ep = gs.current_epoch().to_be_bytes().to_vec();
            let auth = gs.epoch_authenticator()?.as_ref().to_vec();
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, ep, auth, roster(&gs)?]
        }
        5 => {
            if input.len() != 6 { return Err(anyhow!("join expects welcome message")); }
            let welcome = msg(&input[5])?;
            let (mut gs, _) = cl.join_group(None, &welcome, Some(tm))?;
            let gid = gs.group_id().to_vec();
            let ep = gs.current_epoch().to_be_bytes().to_vec();
            let auth = gs.epoch_authenticator()?.as_ref().to_vec();
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, gid, ep, auth, roster(&gs)?]
        }
        6 => {
            if input.len() != 8 { return Err(anyhow!("encrypt expects group id, authenticated data, and plaintext")); }
            let mut gs = cl.load_group(&input[5])?;
            if gs.context().extensions.has_extension(ExtensionType::new(0xF002)) {
                return Err(anyhow!("group carries end_mls and rejects encryption"));
            }
            let gen = gs.peek_next_key_generation()?;
            let aad = input[6].clone();
            let cipher = gs.encrypt_application_message(&input[7], aad.clone())?;
            let ep = gs.current_epoch().to_be_bytes().to_vec();
            let auth = gs.epoch_authenticator()?.as_ref().to_vec();
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, cipher.to_bytes()?, aad, gen.to_be_bytes().to_vec(), ep, auth]
        }
        7 => {
            if input.len() != 7 { return Err(anyhow!("receive expects group id and MLS message")); }
            let incoming = one(&input[6])?;
            let auto = input[5].is_empty();
            let gid = if auto {
                incoming.group_id().ok_or_else(|| anyhow!("MLS message carries no group id"))?.to_vec()
            } else {
                input[5].clone()
            };
            let mut gs = cl.load_group(&gid)?;
            let ep_msg = incoming.epoch().unwrap_or(gs.current_epoch());
            if ep_msg == gs.current_epoch() && hist_get(&hist, &gid, ep_msg).is_none() {
                remember(&mut hist, &gs)?;
            }
            let meta = hist_get(&hist, &gid, ep_msg).ok_or_else(|| anyhow!("message epoch history is unavailable, message epoch {}, group epoch {}", ep_msg, gs.current_epoch()))?;
            let got = gs.process_incoming_message(incoming)?;
            let (kind, plain, aad, ix, sender_id, gen) = match got {
                ReceivedMessage::ApplicationMessage(app) => {
                    let gen = app.unauthenticated_key_generation.ok_or_else(|| anyhow!("MLS application has no generation"))?;
                    let ix = app.sender_index;
                    let who = sender_at(&meta.roster, ix)?;
                    (b"application".to_vec(), app.data().to_vec(), app.authenticated_data, ix, who, gen.to_be_bytes().to_vec())
                }
                ReceivedMessage::Commit(commit) => {
                    let ix = commit.committer;
                    let who = sender_at(&meta.roster, ix)?;
                    (b"commit".to_vec(), Vec::new(), commit.authenticated_data, ix, who, Vec::new())
                }
                ReceivedMessage::Proposal(prop) => {
                    let ix = match prop.sender { ProposalSender::Member(ix) => ix, _ => return Err(anyhow!("non-member proposal sender")) };
                    let who = sender_at(&meta.roster, ix)?;
                    (b"proposal".to_vec(), Vec::new(), prop.authenticated_data, ix, who, Vec::new())
                }
                _ => return Err(anyhow!("unsupported incoming message type")),
            };
            let current_epoch = gs.current_epoch().to_be_bytes().to_vec();
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            let mut out = vec![st, kind, plain, aad, ix.to_be_bytes().to_vec(), sender_id, gen, ep_msg.to_be_bytes().to_vec(), meta.auth, current_epoch, meta.roster];
            if auto {
                out.push(gid);
            }
            out
        }
        8 => {
            if input.len() != 6 { return Err(anyhow!("status expects group id")); }
            let mut gs = cl.load_group(&input[5])?;
            vec![enc_state(&kp, &store, &hist)?, gs.current_epoch().to_be_bytes().to_vec(), gs.epoch_authenticator()?.as_ref().to_vec(), gs.peek_next_key_generation()?.to_be_bytes().to_vec(), roster(&gs)?]
        }
        9 => {
            if input.len() != 9 { return Err(anyhow!("export expects group id, label, context, and length")); }
            let gs = cl.load_group(&input[5])?;
            let len = u32::from_be_bytes(input[8].as_slice().try_into().map_err(|_| anyhow!("export length must be four bytes"))?) as usize;
            let secret = gs.export_secret(&input[6], &input[7], len)?;
            vec![enc_state(&kp, &store, &hist)?, secret.as_ref().to_vec(), gs.current_epoch().to_be_bytes().to_vec()]
        }
        10 => {
            if input.len() != 6 { return Err(anyhow!("group info expects group id")); }
            let gs = cl.load_group(&input[5])?;
            if gs.has_pending_commit() {
                return Err(anyhow!("group info requires an accepted commit state"));
            }
            remember(&mut hist, &gs)?;
            let info = gs.group_info_message_allowing_ext_commit(false)?.to_bytes()?;
            let tree = gs.export_tree().to_bytes()?;
            let epoch = gs.current_epoch().to_be_bytes().to_vec();
            let auth = gs.epoch_authenticator()?.as_ref().to_vec();
            vec![enc_state(&kp, &store, &hist)?, info, tree, epoch, auth]
        }
        11 => {
            if input.len() != 8 { return Err(anyhow!("tree add expects group id, key package, and authenticated data")); }
            let mut gs = cl.load_group(&input[5])?;
            let kpm = msg(&input[6])?;
            let data = input[7].clone();
            let built = gs.commit_builder().add_member(kpm)?.authenticated_data(data).build()?;
            let tree = built.ratchet_tree.ok_or_else(|| anyhow!("separate ratchet tree is missing"))?.to_bytes()?;
            let commit = built.commit_message.to_bytes()?;
            let welcomes = built.welcome_messages.iter().map(MlsMessage::to_bytes).collect::<std::result::Result<Vec<_>, _>>()?;
            let packed = pack(&welcomes)?;
            let ep = gs.current_epoch().to_be_bytes().to_vec();
            let auth = gs.epoch_authenticator()?.as_ref().to_vec();
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, commit, packed, tree, ep, auth, roster(&gs)?]
        }
        12 => {
            if input.len() != 7 { return Err(anyhow!("tree join expects welcome message and ratchet tree")); }
            let welcome = msg(&input[5])?;
            let tree = mls_rs::group::ExportedTree::from_bytes(&input[6])?;
            let (mut gs, _) = cl.join_group(Some(tree), &welcome, Some(tm))?;
            let gid = gs.group_id().to_vec();
            store.delete_group(&gid);
            hist.retain(|(id, _)| id != &gid);
            let ep = gs.current_epoch().to_be_bytes().to_vec();
            let auth = gs.epoch_authenticator()?.as_ref().to_vec();
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, gid, ep, auth, roster(&gs)?]
        }
        13 => {
            if input.len() != 8 { return Err(anyhow!("multi-add expects group id, packed KeyPackages, and authenticated data")); }
            let kps = unpack(&input[6])?;
            if kps.len() < 2 { return Err(anyhow!("multi-add needs at least two KeyPackages")); }
            let mut gs = cl.load_group(&input[5])?;
            let pre = gs.current_epoch();
            let post = pre.checked_add(1).ok_or_else(|| anyhow!("MLS epoch overflow"))?;
            let mut builder = gs.commit_builder();
            for key_package in kps {
                builder = builder.add_member(msg(&key_package)?)?;
            }
            let built = builder.authenticated_data(input[7].clone()).build()?;
            let commit = built.commit_message.to_bytes()?;
            let welcomes = built.welcome_messages.iter().map(MlsMessage::to_bytes).collect::<std::result::Result<Vec<_>, _>>()?;
            let welcome_pack = pack(&welcomes)?;
            let tree = built.ratchet_tree.ok_or_else(|| anyhow!("separate ratchet tree is missing"))?.to_bytes()?;
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, commit, welcome_pack, tree, pre.to_be_bytes().to_vec(), post.to_be_bytes().to_vec()]
        }
        14 => {
            if input.len() != 8 { return Err(anyhow!("remove expects group id, member indexes, and authenticated data")); }
            // Messages (fork): one or more four-byte member indexes, so every device of a person goes in one commit
            if input[6].is_empty() || input[6].len() % 4 != 0 { return Err(anyhow!("member indexes must be four bytes each")); }
            let members: Vec<u32> = input[6].chunks(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect();
            let mut gs = cl.load_group(&input[5])?;
            let pre = gs.current_epoch();
            let post = pre.checked_add(1).ok_or_else(|| anyhow!("MLS epoch overflow"))?;
            let mut builder = gs.commit_builder();
            for member in members {
                builder = builder.remove_member(member)?;
            }
            let built = builder.authenticated_data(input[7].clone()).build()?;
            let commit = built.commit_message.to_bytes()?;
            let st = save(&mut gs, &kp, &store, &mut hist)?;
            vec![st, commit, pre.to_be_bytes().to_vec(), post.to_be_bytes().to_vec()]
        }
        15 => {
            if input.len() != 6 { return Err(anyhow!("group controls expects group id")); }
            let gs = cl.load_group(&input[5])?;
            let exts = &gs.context().extensions;
            let era = exts.get(ExtensionType::new(0xF001)).map(|ext| ext.extension_data).unwrap_or_default();
            let end_mls = u8::from(exts.has_extension(ExtensionType::new(0xF002)));
            vec![enc_state(&kp, &store, &hist)?, era, vec![end_mls]]
        }
        16 => {
            if input.len() != 9 { return Err(anyhow!("key package import expects key package, init key, leaf key, and expiration")); }
            let kpk = KeyPackage::mls_decode_exhaustive(&input[5])?;
            if kpk.mls_encode_to_vec()? != input[5] { return Err(anyhow!("key package encoding is not canonical")); }
            if kpk.cipher_suite != SUITE { return Err(anyhow!("key package cipher suite is not 0x0002")); }
            if input[6].len() != 32 || input[7].len() != 32 { return Err(anyhow!("HPKE private keys must be 32 bytes")); }
            let exp = u64::from_be_bytes(input[8].as_slice().try_into().map_err(|_| anyhow!("expiration must be eight bytes"))?);
            if kpk.expiration()?.seconds_since_epoch() != exp { return Err(anyhow!("expiration differs from the key package lifetime")); }
            let cp = RustCryptoProvider::with_enabled_cipher_suites(vec![SUITE]);
            let cs = cp.cipher_suite_provider(SUITE).ok_or_else(|| anyhow!("suite 2 unavailable"))?;
            let rf = kpk.to_reference(&cs)?.to_vec();
            kp.insert(rf.clone(), KeyPackageData::new(input[5].clone(), input[6].clone().into(), input[7].clone().into(), exp));
            vec![enc_state(&kp, &store, &hist)?, rf]
        }
        17 => {
            if input.len() != 9 { return Err(anyhow!("signed proposal expects group id, proposal type, proposal data, and authenticated data")); }
            let ptype = u16::from_be_bytes(input[6].as_slice().try_into().map_err(|_| anyhow!("proposal type must be two bytes"))?);
            let mut gs = cl.load_group(&input[5])?;
            if gs.has_pending_commit() { return Err(anyhow!("signed proposal requires an accepted commit state")); }
            let sent = gs.propose_custom(CustomProposal::new(ProposalType::new(ptype), input[7].clone()), input[8].clone())?;
            gs.clear_proposal_cache();
            if !matches!(sent.wire_format(), WireFormat::PublicMessage) { return Err(anyhow!("signed proposal is not a PublicMessage")); }
            vec![enc_state(&kp, &store, &hist)?, sent.to_bytes()?, gs.current_epoch().to_be_bytes().to_vec(), gs.epoch_authenticator()?.as_ref().to_vec()]
        }
        _ => return Err(anyhow!("unknown MLS operation")),
    };
    Ok(out)
}

fn jget(env: &mut JNIEnv<'_>, arr: &JObjectArray<'_>, ix: i32) -> Result<Vec<u8>> {
    let obj = env.get_object_array_element(arr, ix)?;
    let raw = JByteArray::from(obj);
    env.convert_byte_array(&raw).map_err(Into::into)
}

fn jret(env: &mut JNIEnv<'_>, vals: &[Vec<u8>]) -> std::result::Result<jobjectArray, jni::errors::Error> {
    let arr = env.new_object_array(vals.len() as i32, "[B", JObject::null())?;
    for (ix, val) in vals.iter().enumerate() {
        let raw = env.byte_array_from_slice(val)?;
        env.set_object_array_element(&arr, ix as i32, raw)?;
    }
    Ok(arr.into_raw())
}

#[no_mangle]
pub extern "system" fn Java_dev_oddbyte_jivingjibe_MlsNative_call(mut env: JNIEnv<'_>, _class: JClass<'_>, op: jint, input: JObjectArray<'_>) -> jobjectArray {
    let fields = (|| -> Result<Vec<Vec<u8>>> {
        let len = env.get_array_length(&input)?;
        (0..len).map(|ix| jget(&mut env, &input, ix)).collect()
    })();
    // Messages (fork): a panic inside the MLS engine (e.g. on a malformed message) comes back as an error
    // instead of aborting the whole app, which would then crash again on the redelivered message
    let output = fields.and_then(|f| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| call_op(op, &f))) {
            Ok(result) => result,
            Err(_) => Err(anyhow!("MLS engine panicked on operation {}", op)),
        }
    }).unwrap_or_else(|e| vec![b"ERR".to_vec(), e.to_string().into_bytes()]);
    jret(&mut env, &output).unwrap_or(std::ptr::null_mut() as jbyteArray as jobjectArray)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose};

    struct Pki {
        root: Vec<u8>,
        key: KeyPair,
    }

    impl Pki {
        fn root_params() -> CertificateParams {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let mut name = DistinguishedName::new();
            name.push(DnType::CommonName, "Synthetic MLS test root");
            params.distinguished_name = name;
            params
        }

        fn new() -> Result<Self> {
            let key = KeyPair::generate()?;
            let cert = Self::root_params().self_signed(&key)?;
            Ok(Self { root: cert.der().to_vec(), key })
        }

        fn leaf(&self, name: &str) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::NoCa;
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, name);
            params.distinguished_name = dn;
            let key = KeyPair::generate()?;
            let root_params = Self::root_params();
            let issuer = rcgen::Issuer::from_params(&root_params, &self.key);
            let cert = params.signed_by(&key, &issuer)?;
            Ok((vec![cert.der().to_vec()], key.serialize_der()))
        }
    }

    fn base(state: &[u8], chain: &[Vec<u8>], signer: &[u8], roots: &[Vec<u8>], now: u64) -> Result<Vec<Vec<u8>>> {
        Ok(vec![state.to_vec(), pack(chain)?, signer.to_vec(), pack(roots)?, now.to_be_bytes().to_vec()])
    }

    fn leaf_index(data: &[u8], cert: &[u8]) -> Result<u32> {
        for entry in unpack(data)? {
            let fields = unpack(&entry)?;
            if fields.len() != 3 || fields[0].len() != 4 { return Err(anyhow!("invalid MLS roster entry")); }
            if unpack(&fields[1])?.iter().any(|item| item == cert) {
                return Ok(u32::from_be_bytes(fields[0].as_slice().try_into()?));
            }
        }
        Err(anyhow!("certificate is absent from MLS roster"))
    }

    fn flow() -> Result<()> {
        let pki = Pki::new()?;
        let roots = vec![pki.root.clone()];
        let now = MlsTime::now().seconds_since_epoch();
        let (ac, ask) = pki.leaf("Alice")?;
        let (bc, bsk) = pki.leaf("Bob")?;
        let (cc, csk) = pki.leaf("Charlie")?;
        let alice0 = base(&[], &ac, &ask, &roots, now)?;
        let bob0 = base(&[], &bc, &bsk, &roots, now)?;
        let charlie0 = base(&[], &cc, &csk, &roots, now)?;
        let bob_kp = call_op(1, &bob0)?;
        let mut alice = call_op(2, &alice0)?;
        let gid = alice[1].clone();
        let mut add = base(&alice[0], &ac, &ask, &roots, now)?;
        add.extend([gid.clone(), bob_kp[1].clone(), b"join aad".to_vec()]);
        let added = call_op(3, &add)?;
        let mut pending_info = base(&added[0], &ac, &ask, &roots, now)?;
        pending_info.push(gid.clone());
        assert!(call_op(10, &pending_info).is_err());
        let welcome = unpack(&added[2])?.into_iter().next().ok_or_else(|| anyhow!("no welcome message"))?;
        let mut accept = base(&added[0], &ac, &ask, &roots, now)?;
        accept.push(gid.clone());
        alice = call_op(4, &accept)?;
        let mut join = base(&bob_kp[0], &bc, &bsk, &roots, now)?;
        join.push(welcome.clone());
        let mut bob = call_op(5, &join)?;
        let mut bob_status = base(&bob[0], &bc, &bsk, &roots, now)?;
        bob_status.push(gid.clone());
        let prior = call_op(8, &bob_status)?;
        let old_roster = bob[4].clone();
        let mut enc = base(&alice[0], &ac, &ask, &roots, now)?;
        enc.extend([gid.clone(), b"aad bytes unchanged".to_vec(), b"payload".to_vec()]);
        let sent = call_op(6, &enc)?;
        assert_eq!(sent[2], b"aad bytes unchanged");
        assert_eq!(sent[3], 0u32.to_be_bytes());
        alice[0] = sent[0].clone();
        let mut recv = base(&bob[0], &bc, &bsk, &roots, now)?;
        recv.extend([gid.clone(), sent[1].clone()]);
        let got = call_op(7, &recv)?;
        assert_eq!(got[1], b"application");
        assert_eq!(got[2], b"payload");
        assert_eq!(got[3], b"aad bytes unchanged");
        assert_eq!(got[6], sent[3]);
        assert_eq!(unpack(&got[10])?.len(), 2);
        let sender = unpack(&got[5])?;
        assert_eq!(sender.len(), 3);
        assert_eq!(unpack(&sender[1])?.len(), 1);
        assert!(!sender[2].is_empty());
        bob[0] = got[0].clone();

        let mut replay = base(&bob[0], &bc, &bsk, &roots, now)?;
        replay.extend([gid.clone(), sent[1].clone()]);
        assert!(call_op(7, &replay).is_err());
        let mut late_enc = base(&alice[0], &ac, &ask, &roots, now)?;
        late_enc.extend([gid.clone(), b"late aad".to_vec(), b"late payload".to_vec()]);
        let late_sent = call_op(6, &late_enc)?;
        alice[0] = late_sent[0].clone();
        let charlie_kp = call_op(1, &charlie0)?;
        let mut add_charlie = base(&alice[0], &ac, &ask, &roots, now)?;
        add_charlie.extend([gid.clone(), charlie_kp[1].clone(), b"commit aad".to_vec()]);
        let commit = call_op(3, &add_charlie)?;
        let mut accept_commit = base(&commit[0], &ac, &ask, &roots, now)?;
        accept_commit.push(gid.clone());
        alice = call_op(4, &accept_commit)?;
        let mut recv_commit = base(&bob[0], &bc, &bsk, &roots, now)?;
        recv_commit.extend([gid.clone(), commit[1].clone()]);
        let committed = call_op(7, &recv_commit)?;
        assert_eq!(committed[1], b"commit");
        assert_eq!(committed[3], b"commit aad");
        assert_eq!(unpack(&committed[10])?.len(), 2);
        assert_eq!(unpack(&committed[5])?.len(), 3);
        bob[0] = committed[0].clone();
        let mut late_recv = base(&bob[0], &bc, &bsk, &roots, now)?;
        late_recv.extend([gid.clone(), late_sent[1].clone()]);
        let late_got = call_op(7, &late_recv)?;
        assert_eq!(late_got[1], b"application");
        assert_eq!(late_got[2], b"late payload");
        assert_eq!(late_got[3], b"late aad");
        assert_eq!(late_got[6], late_sent[3]);
        assert_eq!(late_got[7], prior[1]);
        assert_eq!(late_got[8], prior[2]);
        assert_eq!(late_got[9], committed[9]);
        assert_eq!(late_got[10], old_roster);
        assert_eq!(late_got[5], sender_at(&old_roster, 0)?);
        bob[0] = late_got[0].clone();
        let mut late_replay = base(&bob[0], &bc, &bsk, &roots, now)?;
        late_replay.extend([gid.clone(), late_sent[1].clone()]);
        assert!(call_op(7, &late_replay).is_err());
        let mut join_charlie = base(&charlie_kp[0], &cc, &csk, &roots, now)?;
        join_charlie.push(unpack(&commit[2])?.into_iter().next().ok_or_else(|| anyhow!("no welcome message"))?);
        let charlie = call_op(5, &join_charlie)?;
        assert_eq!(unpack(&charlie[4])?.len(), 3);
        let mut info_in = base(&alice[0], &ac, &ask, &roots, now)?;
        info_in.push(gid.clone());
        let info = call_op(10, &info_in)?;
        assert_eq!(info[3], alice[1]);
        assert_eq!(info[4], alice[2]);
        assert_eq!(msg(&info[1])?.to_bytes()?, info[1]);
        let tree = mls_rs::group::ExportedTree::from_bytes(&info[2])?;
        assert_eq!(tree.roster().members().len(), 3);
        assert!(!info[1].is_empty());
        let mut status = base(&alice[0], &ac, &ask, &roots, now)?;
        status.push(gid.clone());
        let st = call_op(8, &status)?;
        assert_eq!(st[3], 0u32.to_be_bytes());
        assert_eq!(unpack(&st[4])?.len(), 3);
        let mut exp_a = base(&alice[0], &ac, &ask, &roots, now)?;
        exp_a.extend([gid.clone(), b"rcc.export".to_vec(), b"context".to_vec(), 32u32.to_be_bytes().to_vec()]);
        let secret_a = call_op(9, &exp_a)?;
        let mut exp_b = base(&bob[0], &bc, &bsk, &roots, now)?;
        exp_b.extend([gid, b"rcc.export".to_vec(), b"context".to_vec(), 32u32.to_be_bytes().to_vec()]);
        let secret_b = call_op(9, &exp_b)?;
        assert_eq!(secret_a[1].len(), 32);
        assert_eq!(secret_a[1], secret_b[1]);
        Ok(())
    }

    #[test]
    fn joins_with_separate_ratchet_tree() -> Result<()> {
        let pki = Pki::new()?;
        let roots = vec![pki.root.clone()];
        let now = MlsTime::now().seconds_since_epoch();
        let (ac, ask) = pki.leaf("Alice")?;
        let (bc, bsk) = pki.leaf("Bob")?;
        let alice0 = base(&[], &ac, &ask, &roots, now)?;
        let bob0 = base(&[], &bc, &bsk, &roots, now)?;
        let bob_kp = call_op(1, &bob0)?;
        let alice = call_op(2, &alice0)?;
        let gid = alice[1].clone();
        let mut add = base(&alice[0], &ac, &ask, &roots, now)?;
        add.extend([gid.clone(), bob_kp[1].clone(), b"tree aad".to_vec()]);
        let added = call_op(11, &add)?;
        let welcome = unpack(&added[2])?.into_iter().next().ok_or_else(|| anyhow!("no welcome message"))?;
        let mut no_tree = base(&bob_kp[0], &bc, &bsk, &roots, now)?;
        no_tree.push(welcome.clone());
        assert!(call_op(5, &no_tree).is_err());
        let mut join = base(&bob_kp[0], &bc, &bsk, &roots, now)?;
        join.extend([welcome, added[3].clone()]);
        let bob = call_op(12, &join)?;
        assert_eq!(bob[1], gid);
        assert_eq!(unpack(&bob[4])?.len(), 2);
        let mut accept = base(&added[0], &ac, &ask, &roots, now)?;
        accept.push(gid.clone());
        let accepted = call_op(4, &accept)?;
        assert_eq!(bob[2], accepted[1]);
        assert_eq!(bob[3], accepted[2]);
        let mut info_in = base(&accepted[0], &ac, &ask, &roots, now)?;
        info_in.push(gid);
        let info = call_op(10, &info_in)?;
        assert_eq!(info[2], added[3]);
        assert!(!info[1].is_empty());
        Ok(())
    }

    #[test]
    fn multi_add_remove_and_reload() -> Result<()> {
        let pki = Pki::new()?;
        let roots = vec![pki.root.clone()];
        let now = MlsTime::now().seconds_since_epoch();
        let (ac, ask) = pki.leaf("Alice")?;
        let (bc, bsk) = pki.leaf("Bob")?;
        let (cc, csk) = pki.leaf("Charlie")?;
        let alice0 = base(&[], &ac, &ask, &roots, now)?;
        let bob0 = base(&[], &bc, &bsk, &roots, now)?;
        let charlie0 = base(&[], &cc, &csk, &roots, now)?;
        let bob_kp = call_op(1, &bob0)?;
        let charlie_kp = call_op(1, &charlie0)?;
        let wrong_signer = base(&[], &ac, &bsk, &roots, now)?;
        assert!(call_op(1, &wrong_signer).is_err());
        let mut create = alice0.clone();
        create.push(7u32.to_be_bytes().to_vec());
        let profiled = call_op(2, &create)?;
        let profile_gid = profiled[1].clone();
        let mut controls = base(&profiled[0], &ac, &ask, &roots, now)?;
        controls.push(profile_gid.clone());
        let ctrl = call_op(15, &controls)?;
        assert_eq!(ctrl[1], 7u32.to_be_bytes());
        assert_eq!(ctrl[2], [0]);
        let mut era_add = base(&profiled[0], &ac, &ask, &roots, now)?;
        era_add.extend([profile_gid, pack(&[bob_kp[1].clone(), charlie_kp[1].clone()])?, b"era group".to_vec()]);
        assert_eq!(unpack(&call_op(13, &era_add)?[2])?.len(), 1);
        let alice = call_op(2, &alice0)?;
        let gid = alice[1].clone();
        let mut add = base(&alice[0], &ac, &ask, &roots, now)?;
        add.extend([gid.clone(), pack(&[bob_kp[1].clone(), charlie_kp[1].clone()])?, b"two additions".to_vec()]);
        let pending = call_op(13, &add)?;
        assert_eq!(pending[4], 0u64.to_be_bytes());
        assert_eq!(pending[5], 1u64.to_be_bytes());
        let welcomes = unpack(&pending[2])?;
        assert_eq!(welcomes.len(), 1);
        let tree = mls_rs::group::ExportedTree::from_bytes(&pending[3])?;
        assert_eq!(tree.roster().members().len(), 3);
        let mut accept = base(&pending[0], &ac, &ask, &roots, now)?;
        accept.push(gid.clone());
        let alice = call_op(4, &accept)?;
        assert_eq!(alice[1], pending[5]);
        assert_eq!(unpack(&alice[3])?.len(), 3);
        let welcome = welcomes[0].clone();
        let mut join_bob = base(&bob_kp[0], &bc, &bsk, &roots, now)?;
        join_bob.extend([welcome.clone(), pending[3].clone()]);
        let bob = call_op(12, &join_bob)?;
        let mut join_charlie = base(&charlie_kp[0], &cc, &csk, &roots, now)?;
        join_charlie.extend([welcome, pending[3].clone()]);
        let charlie = call_op(12, &join_charlie)?;
        assert_eq!(bob[1], gid);
        assert_eq!(charlie[1], gid);
        assert_eq!(bob[2], alice[1]);
        assert_eq!(charlie[2], alice[1]);
        assert_eq!(bob[3], alice[2]);
        assert_eq!(charlie[3], alice[2]);
        let cix = leaf_index(&alice[3], &cc[0])?;
        let aix = leaf_index(&alice[3], &ac[0])?;
        let mut remove = base(&alice[0], &ac, &ask, &roots, now)?;
        remove.extend([gid.clone(), cix.to_be_bytes().to_vec(), b"remove Charlie".to_vec()]);
        let removed = call_op(14, &remove)?;
        assert_eq!(removed[2], alice[1]);
        assert_eq!(removed[3], 2u64.to_be_bytes());
        let mut invalid = removed[1].clone();
        let last = invalid.len() - 1;
        invalid[last] ^= 1;
        let mut bad_recv = base(&bob[0], &bc, &bsk, &roots, now)?;
        bad_recv.extend([gid.clone(), invalid]);
        assert!(call_op(7, &bad_recv).is_err());
        let mut recv = base(&bob[0], &bc, &bsk, &roots, now)?;
        recv.extend([gid.clone(), removed[1].clone()]);
        let bob_after = call_op(7, &recv)?;
        assert_eq!(bob_after[1], b"commit");
        assert_eq!(bob_after[9], removed[3]);
        assert_eq!(unpack(&bob_after[10])?.len(), 3);
        let mut stale = base(&charlie[0], &cc, &csk, &roots, now)?;
        stale.extend([gid.clone(), aix.to_be_bytes().to_vec(), b"stale member commit".to_vec()]);
        let stale_commit = call_op(14, &stale)?;
        assert_eq!(stale_commit[2], alice[1]);
        let mut reject_stale = base(&bob_after[0], &bc, &bsk, &roots, now)?;
        reject_stale.extend([gid.clone(), stale_commit[1].clone()]);
        assert!(call_op(7, &reject_stale).is_err());
        let mut post_enc = base(&bob_after[0], &bc, &bsk, &roots, now)?;
        post_enc.extend([gid.clone(), b"post-removal aad".to_vec(), b"post-removal payload".to_vec()]);
        let sent = call_op(6, &post_enc)?;
        let mut denied = base(&charlie[0], &cc, &csk, &roots, now)?;
        denied.extend([gid.clone(), sent[1].clone()]);
        assert!(call_op(7, &denied).is_err());
        // Messages (fork): op 14 takes several member indexes and removes them all in one commit
        let bix = leaf_index(&alice[3], &bc[0])?;
        let mut both = cix.to_be_bytes().to_vec();
        both.extend_from_slice(&bix.to_be_bytes());
        let mut remove_both = base(&alice[0], &ac, &ask, &roots, now)?;
        remove_both.extend([gid.clone(), both, b"remove Bob and Charlie".to_vec()]);
        let removed_both = call_op(14, &remove_both)?;
        assert_eq!(removed_both[3], 2u64.to_be_bytes());
        let mut accept_both = base(&removed_both[0], &ac, &ask, &roots, now)?;
        accept_both.push(gid.clone());
        let alice_alone = call_op(4, &accept_both)?;
        assert_eq!(unpack(&alice_alone[3])?.len(), 1);
        let mut bad_width = base(&alice[0], &ac, &ask, &roots, now)?;
        bad_width.extend([gid, vec![0, 0, 1], b"bad".to_vec()]);
        assert!(call_op(14, &bad_width).is_err());
        Ok(())
    }

    #[test]
    fn end_mls_blocks_encryption() -> Result<()> {
        let pki = Pki::new()?;
        let roots = vec![pki.root.clone()];
        let now = MlsTime::now().seconds_since_epoch();
        let (ac, ask) = pki.leaf("Alice")?;
        let kp = InMemoryKeyPackageStorage::new();
        let store = InMemoryGroupStateStorage::new().with_max_epoch_retention(RET)?;
        let client = mkcl(&ac, &roots, &ask, now, kp.clone(), store.clone(), false)?;
        let exts = vec![Extension::new(ExtensionType::new(0xF002), b"end_mls".to_vec())].into();
        let mut group = client.create_group(exts, Default::default(), Some(MlsTime::from(now)))?;
        let gid = group.group_id().to_vec();
        let mut hist = Vec::new();
        let state = save(&mut group, &kp, &store, &mut hist)?;
        let mut controls = base(&state, &ac, &ask, &roots, now)?;
        controls.push(gid.clone());
        assert_eq!(call_op(15, &controls)?[2], [1]);
        let mut enc = base(&state, &ac, &ask, &roots, now)?;
        enc.extend([gid, b"aad".to_vec(), b"blocked".to_vec()]);
        assert!(call_op(6, &enc).is_err());
        Ok(())
    }

    #[test]
    fn exchange_commit_replay_and_roster() -> Result<()> {
        flow()
    }

    #[test]
    fn signs_custom_proposal_without_state_change() -> Result<()> {
        let pki = Pki::new()?;
        let roots = vec![pki.root.clone()];
        let now = MlsTime::now().seconds_since_epoch();
        let (ac, ask) = pki.leaf("Alice")?;
        let (bc, bsk) = pki.leaf("Bob")?;
        let bob_kp = call_op(1, &base(&[], &bc, &bsk, &roots, now)?)?;
        let alice = call_op(2, &base(&[], &ac, &ask, &roots, now)?)?;
        let gid = alice[1].clone();
        let mut add = base(&alice[0], &ac, &ask, &roots, now)?;
        add.extend([gid.clone(), bob_kp[1].clone(), b"aad".to_vec()]);
        let added = call_op(3, &add)?;
        let mut accept = base(&added[0], &ac, &ask, &roots, now)?;
        accept.push(gid.clone());
        let alice = call_op(4, &accept)?;
        let mut join = base(&bob_kp[0], &bc, &bsk, &roots, now)?;
        join.push(unpack(&added[2])?.into_iter().next().ok_or_else(|| anyhow!("no welcome message"))?);
        let bob = call_op(5, &join)?;
        let mut sign = base(&alice[0], &ac, &ask, &roots, now)?;
        sign.extend([gid.clone(), 0xF002u16.to_be_bytes().to_vec(), Vec::new(), b"derived content".to_vec()]);
        let signed = call_op(17, &sign)?;
        assert_eq!(signed[0], alice[0]);
        assert_eq!(&signed[1][..4], &[0, 1, 0, 1]);
        assert_eq!(signed[2], alice[1]);
        assert_eq!(signed[3], alice[2]);
        let parsed = msg(&signed[1])?;
        assert_eq!(parsed.wire_format(), WireFormat::PublicMessage);
        let at = signed[1].windows(15).position(|w| w == b"derived content").ok_or_else(|| anyhow!("no aad in the message"))? + 15;
        assert_eq!(&signed[1][at..at + 3], &[2, 0xF0, 0x02]);
        assert_eq!(signed[1][at + 3] & 0xC0, 0x40);
        let mut bad = base(&alice[0], &ac, &ask, &roots, now)?;
        bad.extend([gid.clone(), vec![0xF0], Vec::new(), Vec::new()]);
        assert!(call_op(17, &bad).is_err());
        let mut recv = base(&bob[0], &bc, &bsk, &roots, now)?;
        recv.extend([gid.clone(), signed[1].clone()]);
        let got = call_op(7, &recv)?;
        assert_eq!(got[1], b"proposal");
        assert_eq!(got[3], b"derived content");
        assert_eq!(got[4], 0u32.to_be_bytes());
        let mut enc = base(&signed[0], &ac, &ask, &roots, now)?;
        enc.extend([gid.clone(), b"after".to_vec(), b"still works".to_vec()]);
        let sent = call_op(6, &enc)?;
        let mut recv2 = base(&bob[0], &bc, &bsk, &roots, now)?;
        recv2.extend([gid, sent[1].clone()]);
        let got2 = call_op(7, &recv2)?;
        assert_eq!(got2[2], b"still works");
        Ok(())
    }

    #[test]
    fn create_with_text_group_id() -> Result<()> {
        let pki = Pki::new()?;
        let roots = vec![pki.root.clone()];
        let now = MlsTime::now().seconds_since_epoch();
        let (ac, ask) = pki.leaf("Alice")?;
        let (bc, bsk) = pki.leaf("Bob")?;
        let id = b"0f8fad5b-d9cb-469f-a165-70867728950e".to_vec();
        let mut bad = base(&[], &ac, &ask, &roots, now)?;
        bad.extend([Vec::new(), vec![0xff, 0xfe]]);
        assert!(call_op(2, &bad).is_err());
        let bob_kp = call_op(1, &base(&[], &bc, &bsk, &roots, now)?)?;
        let mut create = base(&[], &ac, &ask, &roots, now)?;
        create.extend([Vec::new(), id.clone()]);
        let alice = call_op(2, &create)?;
        assert_eq!(alice[1], id);
        let mut add = base(&alice[0], &ac, &ask, &roots, now)?;
        add.extend([id.clone(), bob_kp[1].clone(), b"start".to_vec()]);
        let added = call_op(3, &add)?;
        let welcome = unpack(&added[2])?.into_iter().next().ok_or_else(|| anyhow!("no welcome message"))?;
        let mut join = base(&bob_kp[0], &bc, &bsk, &roots, now)?;
        join.push(welcome);
        assert_eq!(call_op(5, &join)?[1], id);
        Ok(())
    }

    #[test]
    fn accepts_legacy_mlsr1_snapshot() -> Result<()> {
        let mut raw = MAGIC.to_vec();
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        let (kp, gs, hist) = dec_state(&raw)?;
        assert!(hist.is_empty());
        let encoded = enc_state(&kp, &gs, &hist)?;
        assert!(encoded.starts_with(MAGIC));
        assert_eq!(dec_state(&encoded)?.2.len(), 0);
        Ok(())
    }

    #[test]
    fn rejoin() -> Result<()> {
        let pki = Pki::new()?;
        let roots = vec![pki.root.clone()];
        let now = MlsTime::now().seconds_since_epoch();
        let (ac, ask) = pki.leaf("Alice")?;
        let (bc, bsk) = pki.leaf("Bob")?;
        let (cc, csk) = pki.leaf("Charlie")?;
        let gid = b"0f8fad5b-d9cb-469f-a165-70867728950e".to_vec();
        let mut old = base(&[], &bc, &bsk, &roots, now)?;
        old.extend([1u32.to_be_bytes().to_vec(), gid.clone()]);
        let mut bst = call_op(2, &old)?[0].clone();
        let mut rost = Vec::new();
        let mut ep = Vec::new();
        for st in 0..5 {
            let mut chg = base(&bst, &bc, &bsk, &roots, now)?;
            let op = if st % 2 == 0 {
                chg.extend([gid.clone(), call_op(1, &base(&[], &cc, &csk, &roots, now)?)?[1].clone(), Vec::new()]);
                3
            } else {
                chg.extend([gid.clone(), leaf_index(&rost, &cc[0])?.to_be_bytes().to_vec(), Vec::new()]);
                14
            };
            let mut acc = base(&call_op(op, &chg)?[0], &bc, &bsk, &roots, now)?;
            acc.push(gid.clone());
            let out = call_op(4, &acc)?;
            bst = out[0].clone();
            ep = out[1].clone();
            rost = out[3].clone();
        }
        assert_eq!(ep, 5u64.to_be_bytes());
        let bkp = call_op(1, &base(&bst, &bc, &bsk, &roots, now)?)?;
        let mut mk = base(&[], &ac, &ask, &roots, now)?;
        mk.extend([2u32.to_be_bytes().to_vec(), gid.clone()]);
        let alc = call_op(2, &mk)?;
        let mut add = base(&alc[0], &ac, &ask, &roots, now)?;
        add.extend([gid.clone(), bkp[1].clone(), Vec::new()]);
        let added = call_op(11, &add)?;
        let mut acc = base(&added[0], &ac, &ask, &roots, now)?;
        acc.push(gid.clone());
        let alc = call_op(4, &acc)?;
        let wel = unpack(&added[2])?.into_iter().next().ok_or_else(|| anyhow!("no welcome message"))?;
        let mut jn = base(&bkp[0], &bc, &bsk, &roots, now)?;
        jn.extend([wel, added[3].clone()]);
        let bob = call_op(12, &jn)?;
        assert_eq!(bob[1], gid);
        assert_eq!(bob[2], 1u64.to_be_bytes());
        let mut ctl = base(&bob[0], &bc, &bsk, &roots, now)?;
        ctl.push(gid.clone());
        assert_eq!(call_op(15, &ctl)?[1], 2u32.to_be_bytes());
        let mut enc = base(&alc[0], &ac, &ask, &roots, now)?;
        enc.extend([gid.clone(), b"era 2".to_vec(), b"new era".to_vec()]);
        let sent = call_op(6, &enc)?;
        let mut rcv = base(&bob[0], &bc, &bsk, &roots, now)?;
        rcv.extend([Vec::new(), sent[1].clone()]);
        let got = call_op(7, &rcv)?;
        assert_eq!(got[2], b"new era");
        assert_eq!(got[7], 1u64.to_be_bytes());
        let kpc = call_op(1, &base(&[], &cc, &csk, &roots, now)?)?;
        let mut add2 = base(&sent[0], &ac, &ask, &roots, now)?;
        add2.extend([gid.clone(), kpc[1].clone(), Vec::new()]);
        let cmt = call_op(3, &add2)?;
        let mut acc2 = base(&cmt[0], &ac, &ask, &roots, now)?;
        acc2.push(gid.clone());
        let alc2 = call_op(4, &acc2)?;
        let mut rc2 = base(&got[0], &bc, &bsk, &roots, now)?;
        rc2.extend([gid.clone(), cmt[1].clone()]);
        let gc = call_op(7, &rc2)?;
        assert_eq!(gc[1], b"commit");
        assert_eq!(gc[9], 2u64.to_be_bytes());
        let mut enc2 = base(&alc2[0], &ac, &ask, &roots, now)?;
        enc2.extend([gid.clone(), Vec::new(), b"epoch 2".to_vec()]);
        let s2 = call_op(6, &enc2)?;
        let mut rc3 = base(&gc[0], &bc, &bsk, &roots, now)?;
        rc3.extend([gid, s2[1].clone()]);
        assert_eq!(call_op(7, &rc3)?[2], b"epoch 2");
        Ok(())
    }

    #[test]
    fn rejects_wrong_trust_root() -> Result<()> {
        let trusted = Pki::new()?;
        let foreign = Pki::new()?;
        let (chain, signer) = foreign.leaf("Mallory")?;
        let now = MlsTime::now().seconds_since_epoch();
        let fields = base(&[], &chain, &signer, &[trusted.root], now)?;
        assert!(call_op(1, &fields).is_err());
        Ok(())
    }

    fn vl(raw: &[u8]) -> Vec<u8> {
        let n = raw.len();
        assert!(n < 0x4000);
        let mut out = if n < 0x40 { vec![n as u8] } else { (0x4000 | n as u16).to_be_bytes().to_vec() };
        out.extend_from_slice(raw);
        out
    }

    #[test]
    fn imports_last_resort_key_package_and_reads_group_id() -> Result<()> {
        let pki = Pki::new()?;
        let roots = vec![pki.root.clone()];
        let now = MlsTime::now().seconds_since_epoch();
        let (ac, ask) = pki.leaf("Alice")?;
        let (bc, bsk) = pki.leaf("Bob")?;
        let (cc, csk) = pki.leaf("Charlie")?;
        let kps = InMemoryKeyPackageStorage::new();
        let gss = InMemoryGroupStateStorage::new().with_max_epoch_retention(RET)?;
        let bcl = mkcl(&bc, &roots, &bsk, now, kps.clone(), gss, false)?;
        let lr: ExtensionList = vec![Extension::new(ExtensionType::new(10), Vec::new())].into();
        let kpm = bcl.generate_key_package_message(lr, Default::default(), Some(MlsTime::from(now)))?.to_bytes()?;
        let mut held = kps.key_packages();
        assert_eq!(held.len(), 1);
        let (id, kpd) = held.remove(0);
        assert_eq!(kpm[..4], [0, 1, 0, 5]);
        assert_eq!(kpm[4..], kpd.key_package_bytes[..]);
        let mut imp = base(&[], &bc, &bsk, &roots, now)?;
        imp.extend([kpd.key_package_bytes.clone(), kpd.init_key.to_vec(), kpd.leaf_node_key.to_vec(), kpd.expiration.to_be_bytes().to_vec()]);
        let got = call_op(16, &imp)?;
        assert_eq!(got[1], id);
        let cp = RustCryptoProvider::with_enabled_cipher_suites(vec![SUITE]);
        let cs = cp.cipher_suite_provider(SUITE).ok_or_else(|| anyhow!("suite 2 unavailable"))?;
        let mut pre = vl(b"MLS 1.0 KeyPackage Reference");
        pre.extend(vl(&kpd.key_package_bytes));
        assert_eq!(cs.hash(&pre)?, got[1]);
        assert_eq!(dec_state(&got[0])?.0.key_packages(), vec![(id, kpd.clone())]);
        let mut short = imp.clone();
        short[6].pop();
        assert!(call_op(16, &short).is_err());
        let mut late = imp.clone();
        late[8] = (kpd.expiration + 1).to_be_bytes().to_vec();
        assert!(call_op(16, &late).is_err());
        let mut tail = imp.clone();
        tail[5].push(0);
        assert!(call_op(16, &tail).is_err());
        let mut wrap = imp.clone();
        wrap[5] = kpm.clone();
        assert!(call_op(16, &wrap).is_err());

        let mut create = base(&[], &ac, &ask, &roots, now)?;
        create.push(7u32.to_be_bytes().to_vec());
        let alice = call_op(2, &create)?;
        let gid = alice[1].clone();
        let mut add = base(&alice[0], &ac, &ask, &roots, now)?;
        add.extend([gid.clone(), kpm.clone(), b"welcome aad".to_vec()]);
        let added = call_op(11, &add)?;
        let welcome = unpack(&added[2])?.into_iter().next().ok_or_else(|| anyhow!("no welcome message"))?;
        let mut join = base(&got[0], &bc, &bsk, &roots, now)?;
        join.extend([welcome, added[3].clone()]);
        let bob = call_op(12, &join)?;
        assert_eq!(bob[1], gid);
        assert!(dec_state(&bob[0])?.0.key_packages().is_empty());
        let mut accept = base(&added[0], &ac, &ask, &roots, now)?;
        accept.push(gid.clone());
        let alice = call_op(4, &accept)?;
        assert_eq!(bob[2], alice[1]);
        assert_eq!(bob[3], alice[2]);
        let mut ctl = base(&bob[0], &bc, &bsk, &roots, now)?;
        ctl.push(gid.clone());
        assert_eq!(call_op(15, &ctl)?[1], 7u32.to_be_bytes());
        let mut enc = base(&alice[0], &ac, &ask, &roots, now)?;
        enc.extend([gid.clone(), b"app aad".to_vec(), b"first".to_vec()]);
        let sent = call_op(6, &enc)?;
        let mut enc2 = base(&sent[0], &ac, &ask, &roots, now)?;
        enc2.extend([gid.clone(), b"app aad".to_vec(), b"second".to_vec()]);
        let sent2 = call_op(6, &enc2)?;
        let mut recv = base(&bob[0], &bc, &bsk, &roots, now)?;
        recv.extend([Vec::new(), sent[1].clone()]);
        let got1 = call_op(7, &recv)?;
        assert_eq!(got1.len(), 12);
        assert_eq!(got1[11], gid);
        assert_eq!(got1[2], b"first");
        assert_eq!(got1[8], alice[2]);
        let mut recv2 = base(&got1[0], &bc, &bsk, &roots, now)?;
        recv2.extend([gid.clone(), sent2[1].clone()]);
        let got2 = call_op(7, &recv2)?;
        assert_eq!(got2.len(), 11);
        assert_eq!(got2[2], b"second");
        let mut replay = base(&got2[0], &bc, &bsk, &roots, now)?;
        replay.extend([Vec::new(), sent[1].clone()]);
        assert!(call_op(7, &replay).is_err());
        let mut stray = base(&[], &cc, &csk, &roots, now)?;
        stray.extend([Vec::new(), sent2[1].clone()]);
        assert!(call_op(7, &stray).is_err());
        let mut nogid = base(&got2[0], &bc, &bsk, &roots, now)?;
        nogid.extend([Vec::new(), kpm]);
        let err = call_op(7, &nogid).err().ok_or_else(|| anyhow!("op 7 took a KeyPackage message"))?;
        assert_eq!(err.to_string(), "MLS message carries no group id");
        Ok(())
    }
}
