// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kururin
//! Messages (fork): XEdDSA signature checks for the legacy (Etouffee) prekeys, the way libsignal does them.

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

/// Checks an XEdDSA signature.
/// `pub_key` is the X25519 public key: 32 bytes, or 33 w/ the 0x05 Signal type byte first.
/// The sign bit of the Edwards key rides in the top bit of the last signature byte.
pub fn verify(pub_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let u: [u8; 32] = match pub_key.len() {
        32 => pub_key.try_into().unwrap(),
        33 if pub_key[0] == 5 => pub_key[1..].try_into().unwrap(),
        _ => return false,
    };
    if sig.len() != 64 {
        return false;
    }
    let a = match MontgomeryPoint(u).to_edwards((sig[63] & 0x80) >> 7) {
        Some(p) => p,
        None => return false,
    };
    let cap_a = a.compress();
    let mut cap_r = [0u8; 32];
    cap_r.copy_from_slice(&sig[..32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    s[31] &= 0x7f;
    if s[31] & 0xe0 != 0 {
        return false;
    }
    let s = match Option::<Scalar>::from(Scalar::from_canonical_bytes(s)) {
        Some(v) => v,
        None => return false,
    };
    let mut hs = Sha512::new();
    hs.update(cap_r);
    hs.update(cap_a.as_bytes());
    hs.update(msg);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&hs.finalize());
    let h = Scalar::from_bytes_mod_order_wide(&wide);
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&h, &(-a), &s).compress();
    check.as_bytes() == &cap_r
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;

    /// Signs the way Cid.xsig does (the XEdDSA spec), for the tests.
    pub fn sign(k: [u8; 32], msg: &[u8], rnd: [u8; 64]) -> ([u8; 32], [u8; 64]) {
        let mut kc = k;
        kc[0] &= 248;
        kc[31] &= 127;
        kc[31] |= 64;
        let a = Scalar::from_bytes_mod_order(kc);
        let ed = (&a * ED25519_BASEPOINT_TABLE).compress();
        let sb = ed.as_bytes()[31] & 0x80;
        let pub_u = (&a * ED25519_BASEPOINT_TABLE).to_montgomery().to_bytes();
        let mut pf = [0xffu8; 32];
        pf[0] = 0xfe;
        let mut hr = Sha512::new();
        hr.update(pf);
        hr.update(kc);
        hr.update(msg);
        hr.update(rnd);
        let mut w = [0u8; 64];
        w.copy_from_slice(&hr.finalize());
        let r = Scalar::from_bytes_mod_order_wide(&w);
        let rp = (&r * ED25519_BASEPOINT_TABLE).compress();
        let mut hh = Sha512::new();
        hh.update(rp.as_bytes());
        hh.update(ed.as_bytes());
        hh.update(msg);
        let mut w2 = [0u8; 64];
        w2.copy_from_slice(&hh.finalize());
        let h = Scalar::from_bytes_mod_order_wide(&w2);
        // like Cid.xsig: hash w/ the real Edwards key, then park its sign bit in the last byte
        let s = h * a + r;
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(rp.as_bytes());
        out[32..].copy_from_slice(s.as_bytes());
        out[63] |= sb;
        (pub_u, out)
    }

    #[test]
    fn signs_and_verifies() {
        for seed in 0u8..40 {
            let k = [seed.wrapping_mul(7).wrapping_add(1); 32];
            let msg = [5u8, seed, 1, 2, 3];
            let (pk, sig) = sign(k, &msg, [seed; 64]);
            assert!(verify(&pk, &msg, &sig), "seed {seed}");
            let mut p33 = vec![5u8];
            p33.extend_from_slice(&pk);
            assert!(verify(&p33, &msg, &sig), "33 byte key, seed {seed}");
            // wrong message, flipped signature bytes, other key: all fail
            assert!(!verify(&pk, &[5u8, seed, 1, 2, 4], &sig));
            let mut bad = sig;
            bad[5] ^= 1;
            assert!(!verify(&pk, &msg, &bad));
            let mut bad2 = sig;
            bad2[40] ^= 1;
            assert!(!verify(&pk, &msg, &bad2));
            let (pk2, _) = sign([seed.wrapping_add(99); 32], &msg, [0; 64]);
            assert!(!verify(&pk2, &msg, &sig));
        }
    }

    #[test]
    fn rejects_bad_shapes() {
        assert!(!verify(&[0u8; 31], b"m", &[0u8; 64]));
        assert!(!verify(&[6u8; 33], b"m", &[0u8; 64]));
        assert!(!verify(&[9u8; 32], b"m", &[0u8; 63]));
        assert!(!verify(&[9u8; 32], b"m", &[0u8; 64]));
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Signatures made by the Java signer in Cid.xsig (copied math, fixed keys), checked w/ the
    /// X25519 public key derived independently here.
    #[test]
    fn verifies_java_signatures() {
        let v: &[(&str, &str, &str)] = &[
            ("309d41baf78afe0de1bbe7ae28c0450ce43c084f4bbb2bf1839dee466d852c75", "056a61aa9a0c6117bd6743e7dc978573998e685e885cb361f86c974620bebfb011", "2f9ceb3f957574f1d843213a8c6ed25ff3b9f0d13a435c4ec5a3c06eaccb0549ff87b7f9076515168ed2f44cba23751232dca0bb74231ef6b9adf8d6b105d804"),
            ("18572b40f27f72d37f347b5d9979162cfa959d2832a46196d92c304697e95340", "056cc4a45eb32f92829e8d14ee827c94edc93517ef7da4c0ce2972cc9b060b08b6", "515a15824872a3e441b060b035799d60b7be87c4766f07324f41658d83bc0e80bb0bc04aa19e1f91842b60bb5a1c36e2cf2aff3ad88c0a8779c77e45ffd90a0d"),
            ("b8c00bd26fae51303f23fba277b4e0602cbf7e5e9ba8ec22daa9395cbb3cb06f", "05f2456f0a5717a6b5bb127579092bb2831b0279bb5070f331dc11786481868c36", "e26cdd380b9aa8817cf4334e54808c2f9fcf9df365ba4befe0dd9039362084aa33555441f57edfa442801825d52962eb762b86b56c30d27bccae8af86f85af06"),
            ("a07a548c5dcdc46ba917160239c103a2db67f4c18eef29b32fa68ba1aa5db950", "05fbfb1177b555921451ec577ca9fa5e105f6c4adb3d2fdfc7b360271f6244ce3d", "c1390e30c90c1599dd5410b7074fd0ebf3e663b82e2f24cc8f18cf7f5046bc4facda21a27bda75fea94f686dcecb70a987d4b576da62317d0c3d70c276024d07"),
            ("786f3a4e7854b9ff2181378ac08dc8cbbba296a2c5a3adb1e76e522063b8ba57", "05d0507fa7ea6bcaa20ffe06f6b4a9aba00c570946defa77f530dd7b4ae498753e", "8d4688fcb7b991e4e80ae4458dc681d2abe612d02f1d561fc11fcbdc28bb2364cf733044aeba5e0c9da0324596a1acba81d83d15a144c10204a22de61d3b918c"),
            ("c8937a9dacd9bb1373f1425c6a4f6ec6e604d75de8e5604784b082fa0a523266", "05344f2ebdb9b35f93e6a6eb894d6a6e4955094702341355bc3251cd3d81ad50aa", "04795448bf82aae9fd2a4078601024a116e1b36190a69d40e8340ce4c2f6e7b6a1b44b18e848b387bdd31d4d292ca8214a9d5710f6d4b31413f456ee4a0b9a09"),
            ("a0a95f8c1c1e0041a3253e48f96cac67f4c5adf728f93cfceb618de7539f0866", "05970c580fbcc7ba9d29990339c14a028d8f41cf3a315f0490a680853957974d1c", "a2dcd3b7c74bb87475a8f7d1376ce7120898ebb0719f8e5fb025e845feb942c6010836db29443a04f2999c3867426bf54ada903172e9d3e4571aafeacae35c03"),
            ("e052c9b46df953e76653309755566dd5f69b9625e70c9c423cb2f101f31c5576", "0531ffa3e5edc4657d1e42d4de2bd3926d76586fc01917421277bdf1aaea5dd246", "bc57460e7596c09edcf8cb4f0709e4a640b3243ce98b623f5073e57ccb8388e168634a995543ae42b281aeb2a85adf05af01b82c9a8c70cf5b793c3f927b0d0b"),
            ("d042e0b996033d825222318297960adb864381c6bc0665c59d41476048777968", "050be2dc7ebdf0203db574b2fe0ceb665454fe281c96010317cad0cc65a00b85f7", "1c9c16327d809c89948db5e9ddff8acc8ee0c428243eae2c4b55e147f5403e27800a3b04f2e3e0eb3ed71cb93c31df6694e1128bf3c52c8336025c10e2bfcd8f"),
            ("e89cfe9833f9d988b3daebbe4fda8a8cbb4ad8c05c811c5454f145f830175a78", "054290e7f29b4663937327a1d533e70340371a722b8c571a0537e684905d961ad5", "97bdc0545f83fdddcd5775459d1c4b6d65db8ea7163f0ac14a4cf23e2878877fcc61700544c0f3d24ff16eac322fe3eafefc96a29f249401e39856922f0b1301"),
            ("40ee892af24d6f60cb89737b2240f600f9db9f92e137014842ca6d8453a64c49", "05140fb6d49ccaf7cbf927ad6571010eae61e2d9509c354457fac9c8911e0a57b5", "ae9d9b6068742f2635765ed7531b63368bdfb626664c4f373cebf54f1ad7130414099af12cb8013e9cc93b75c83af618f52df02d7b9c58adea204fde3b76d20c"),
            ("f8c9b53781eea493d8bcb8d23ad53fba14177f43a8019798f834fe747f166c51", "05ef871bbd4b3ee273ef4ef1687f715f6cf9dbce535c77a57ce3e58aeb3710d709", "3e0565957121c4ce9c670f2b73820c8d883a2efd01a889f8f32250c33a510e4e2544ded8f183a6935cff195989546c4ad0cdb5edcbd767da57004efdcce69585"),
        ];
        for (k, m, g) in v {
            let k: [u8; 32] = unhex(k).try_into().unwrap();
            let pk = MontgomeryPoint::mul_base_clamped(k).to_bytes();
            let (m, g) = (unhex(m), unhex(g));
            assert!(verify(&pk, &m, &g), "java vector {k:?}");
            let mut m2 = m.clone();
            m2[3] ^= 1;
            assert!(!verify(&pk, &m2, &g));
        }
    }
}
