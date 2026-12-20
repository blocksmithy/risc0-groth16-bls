//! Native Rust verifier for the BLS12-381 PLONK proofs of the stark-to-snark-bls gnark prover. It
//! checks what gnark v0.16.5 `backend/plonk/bls12-381` `Verify` checks, with the same transcript.
//!
//! The one deliberate difference: gnark folds the two KZG openings (at ζ and at ζω) with a random
//! factor into one pairing check. Here each opening gets its own, so no randomness is needed.
//!
//! Inputs are the portable PLONK v1 byte format (`go/serialize/plonk.go`).
//!
//! # Which function to call
//!
//! Use [`verify_receipt`]. The caller says which statement it expects, and the five public inputs are
//! computed from it. [`verify_portable`] checks the proof only: it takes the public inputs as given,
//! so it says nothing about *what* was proven unless the caller compares them itself.
//!
//! In both cases the caller names the verifying key it trusts. This crate has no default key. The key
//! is a deterministic function of the circuit and of public KZG parameters, so it can be recomputed:
//! `groth16bls setup --format plonk --commons FILE`.
//!
//! # A proof is not an identifier
//!
//! Every byte of the inputs is significant, but the same statement has many valid proofs. To detect
//! duplicates use the statement, never a proof or its hash.

#![no_std]

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};

use bls12_381::{multi_miller_loop, G1Affine, G1Projective, G2Affine, G2Prepared, Gt, Scalar};
use group::Curve;
use sha2::{Digest, Sha256};

/// First bytes of a portable PLONK verifying key.
pub const VK_MAGIC: &[u8; 8] = b"BLSPLNK1";
/// Domain separator of gnark's hash from a commitment to the value its gate row is set to.
const BSB22_DST: &[u8] = b"BSB22-Plonk";
/// Values opened at ζ besides the Qcp: linearised polynomial, l, r, o, s1, s2.
const N_FIXED_CLAIMS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Truncated(&'static str),
    /// The input goes on after the last field of its format.
    TrailingBytes(&'static str),
    BadPoint(&'static str),
    BadScalar(&'static str),
    UnsupportedShape(String),
    /// The values opened at ζ do not satisfy the gate and permutation equation.
    AlgebraicRelation,
    /// A KZG opening is wrong: at ζ, or at ζω.
    OpeningFailed(&'static str),
    /// ζ fell into the evaluation domain, where the equations are undefined. Cannot happen by chance.
    DegenerateChallenge,
}

/// Parsed portable verifying key. Only [`parse_vk`] makes one, so its parameters have been checked.
pub struct VerifyingKey {
    n: u64,
    n_public: u32,
    omega: Scalar,
    coset_shift: Scalar,
    s: [G1Affine; 3],
    ql: G1Affine,
    qr: G1Affine,
    qm: G1Affine,
    qo: G1Affine,
    qk: G1Affine,
    qcp: Vec<G1Affine>,
    commitment_rows: Vec<u64>,
    tau_g2: G2Affine,
}

/// Parsed portable proof.
pub struct Proof {
    lro: [G1Affine; 3],
    z: G1Affine,
    h: [G1Affine; 3],
    bsb22: Vec<G1Affine>,
    opening: G1Affine,
    claims: Vec<Scalar>,
    shifted_opening: G1Affine,
    z_shifted: Scalar,
}

// ---------------------------------------------------------------------------
// parsing
// ---------------------------------------------------------------------------

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N], Error> {
        let (head, rest) = self.b.split_at_checked(N).ok_or(Error::Truncated(what))?;
        self.b = rest;
        let mut out = [0u8; N];
        out.copy_from_slice(head);
        Ok(out)
    }
    fn u32(&mut self, what: &'static str) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(what)?))
    }
    fn u64(&mut self, what: &'static str) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(what)?))
    }
    fn scalar(&mut self, what: &'static str) -> Result<Scalar, Error> {
        let mut b: [u8; 32] = self.take(what)?;
        b.reverse();
        Option::from(Scalar::from_bytes(&b)).ok_or(Error::BadScalar(what))
    }
    fn g1(&mut self, what: &'static str) -> Result<G1Affine, Error> {
        Option::from(G1Affine::from_compressed(&self.take(what)?)).ok_or(Error::BadPoint(what))
    }
    fn g2(&mut self, what: &'static str) -> Result<G2Affine, Error> {
        Option::from(G2Affine::from_compressed(&self.take(what)?)).ok_or(Error::BadPoint(what))
    }
    /// Every parser ends here, so that no two byte strings parse to the same value.
    fn finish(self, what: &'static str) -> Result<(), Error> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes(what))
        }
    }
}

// Counts come from the input. Never reserve memory from them: a hostile u32 asks for hundreds of GB.
// `Vec::new()` grows only as far as the reads succeed.

/// Reads the portable verifying key (`vk.portable.bin`) and checks its parameters.
pub fn parse_vk(bytes: &[u8]) -> Result<VerifyingKey, Error> {
    let shape = |s: &str| Err(Error::UnsupportedShape(s.into()));
    let mut r = Reader { b: bytes };
    if &r.take::<8>("magic")? != VK_MAGIC {
        return shape("not a portable PLONK verifying key");
    }
    let n = r.u64("n")?;
    let n_public = r.u32("nbPublic")?;
    let omega = r.scalar("omega")?;
    let coset_shift = r.scalar("coset shift")?;
    let s = [r.g1("S1")?, r.g1("S2")?, r.g1("S3")?];
    let ql = r.g1("Ql")?;
    let qr = r.g1("Qr")?;
    let qm = r.g1("Qm")?;
    let qo = r.g1("Qo")?;
    let qk = r.g1("Qk")?;
    let n_c = r.u32("nC")?;
    let mut qcp = Vec::new();
    let mut commitment_rows = Vec::new();
    for _ in 0..n_c {
        qcp.push(r.g1("Qcp")?);
        commitment_rows.push(r.u64("commitment row")?);
    }
    let tau_g2 = r.g2("tau_g2")?;
    r.finish("verifying key")?;

    if !n.is_power_of_two() || !(2..=1 << 32).contains(&n) {
        return shape("the domain size is not a power of two between 2 and 2^32");
    }
    // ω has order exactly n: with n a power of two this is ω^(n/2) = -1.
    if pow(&omega, n / 2) != -Scalar::one() {
        return shape("omega does not generate the domain");
    }
    // H, uH and u²H have to be disjoint for the permutation argument.
    let u_n = pow(&coset_shift, n);
    if u_n == Scalar::one() || u_n.square() == Scalar::one() || coset_shift == Scalar::zero() {
        return shape("the coset shift does not separate the wire columns");
    }
    if u64::from(n_public) >= n || commitment_rows.iter().any(|&row| row >= n - u64::from(n_public)) {
        return shape("a public input or commitment row is outside the domain");
    }
    Ok(VerifyingKey {
        n,
        n_public,
        omega,
        coset_shift,
        s,
        ql,
        qr,
        qm,
        qo,
        qk,
        qcp,
        commitment_rows,
        tau_g2,
    })
}

/// Reads the portable proof (`proof.portable.bin`).
pub fn parse_proof(bytes: &[u8]) -> Result<Proof, Error> {
    let mut r = Reader { b: bytes };
    let lro = [r.g1("L")?, r.g1("R")?, r.g1("O")?];
    let z = r.g1("Z")?;
    let h = [r.g1("H0")?, r.g1("H1")?, r.g1("H2")?];
    let n_c = r.u32("nC")?;
    let mut bsb22 = Vec::new();
    for _ in 0..n_c {
        bsb22.push(r.g1("Bsb22")?);
    }
    let opening = r.g1("opening at zeta")?;
    let mut claims = Vec::new();
    for _ in 0..N_FIXED_CLAIMS + bsb22.len() {
        claims.push(r.scalar("value at zeta")?);
    }
    let shifted_opening = r.g1("opening at zeta*omega")?;
    let z_shifted = r.scalar("z(zeta*omega)")?;
    r.finish("proof")?;
    Ok(Proof {
        lro,
        z,
        h,
        bsb22,
        opening,
        claims,
        shifted_opening,
        z_shifted,
    })
}

/// Reads the portable public inputs (`public.portable.bin`): u32 count ‖ u32 limbs (1) ‖ scalars.
pub fn parse_public(bytes: &[u8]) -> Result<Vec<Scalar>, Error> {
    let mut r = Reader { b: bytes };
    let n = r.u32("n_inner_pub")?;
    let limbs = r.u32("n_limbs_per_scalar")?;
    if limbs != 1 {
        return Err(Error::UnsupportedShape(format!(
            "n_limbs_per_scalar = {limbs}, native verifier requires 1"
        )));
    }
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(r.scalar("public input")?);
    }
    r.finish("public inputs")?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// transcript
// ---------------------------------------------------------------------------

/// One challenge of gnark-crypto's fiat-shamir transcript: SHA-256(name ‖ previous hash ‖ bindings).
/// The hash itself goes into the next challenge, its value mod r into the equations.
struct Challenge(Sha256);

impl Challenge {
    fn new(name: &str, previous: &[u8]) -> Self {
        Self(Sha256::new().chain_update(name).chain_update(previous))
    }
    fn point(mut self, p: &G1Affine) -> Self {
        self.0.update(p.to_uncompressed());
        self
    }
    fn points<'a>(self, ps: impl IntoIterator<Item = &'a G1Affine>) -> Self {
        ps.into_iter().fold(self, Self::point)
    }
    fn scalars<'a>(mut self, xs: impl IntoIterator<Item = &'a Scalar>) -> Self {
        for x in xs {
            let mut b = x.to_bytes();
            b.reverse();
            self.0.update(b);
        }
        self
    }
    fn finish(self) -> ([u8; 32], Scalar) {
        let h: [u8; 32] = self.0.finalize().into();
        (h, reduce_be(&h))
    }
}

/// A big-endian number of at most 64 bytes, mod r.
fn reduce_be(bytes: &[u8]) -> Scalar {
    let mut wide = [0u8; 64];
    for (w, b) in wide.iter_mut().zip(bytes.iter().rev()) {
        *w = *b;
    }
    Scalar::from_bytes_wide(&wide)
}

/// gnark's `fr.Hash(msg, dst, 1)`: RFC 9380 expand_message_xmd with SHA-256 to 48 bytes, mod r.
fn hash_to_field(msg: &[u8], dst: &[u8]) -> Scalar {
    let dst_prime = [dst, &[dst.len() as u8]].concat();
    let b0: [u8; 32] = Sha256::new()
        .chain_update([0u8; 64])
        .chain_update(msg)
        .chain_update([0, 48, 0])
        .chain_update(&dst_prime)
        .finalize()
        .into();
    let b1: [u8; 32] = Sha256::new()
        .chain_update(b0)
        .chain_update([1])
        .chain_update(&dst_prime)
        .finalize()
        .into();
    let mut x = b0;
    x.iter_mut().zip(b1).for_each(|(a, b)| *a ^= b);
    let b2: [u8; 32] = Sha256::new()
        .chain_update(x)
        .chain_update([2])
        .chain_update(&dst_prime)
        .finalize()
        .into();
    reduce_be(&[&b1[..], &b2[..16]].concat())
}

// ---------------------------------------------------------------------------
// verification
// ---------------------------------------------------------------------------

fn pow(base: &Scalar, e: u64) -> Scalar {
    base.pow_vartime(&[e, 0, 0, 0])
}

fn combine<'a>(terms: impl IntoIterator<Item = (Scalar, &'a G1Affine)>) -> G1Affine {
    terms
        .into_iter()
        .map(|(s, p)| p * s)
        .sum::<G1Projective>()
        .to_affine()
}

/// Checks that the polynomial behind `commitment` has value `value` at `point`:
/// e(C − value·G + point·W, G₂) · e(−W, τG₂) = 1.
fn opening_holds(
    tau_g2: &G2Prepared,
    commitment: &G1Affine,
    point: &Scalar,
    value: &Scalar,
    witness: &G1Affine,
) -> bool {
    let g1 = G1Affine::generator();
    let left = combine([(Scalar::one(), commitment), (-value, &g1), (*point, witness)]);
    multi_miller_loop(&[
        (&left, &G2Prepared::from(G2Affine::generator())),
        (&-witness, tau_g2),
    ])
    .final_exponentiation()
        == Gt::identity()
}

/// Checks a parsed proof against a key and the public inputs. Like [`verify_portable`] it checks the
/// proof only: the caller must know that `public` is the statement it expects.
pub fn verify(vk: &VerifyingKey, proof: &Proof, public: &[Scalar]) -> Result<(), Error> {
    let n_c = vk.qcp.len();
    if proof.bsb22.len() != n_c {
        return Err(Error::UnsupportedShape(format!(
            "the proof has {} commitments, the key {n_c}",
            proof.bsb22.len()
        )));
    }
    if public.len() != vk.n_public as usize {
        return Err(Error::UnsupportedShape(format!(
            "got {} public inputs, expected {}",
            public.len(),
            vk.n_public
        )));
    }

    // Challenges. gamma binds the circuit and the statement, every later one the one before it.
    let (gamma_hash, gamma) = Challenge::new("gamma", &[])
        .points(&vk.s)
        .points([&vk.ql, &vk.qr, &vk.qm, &vk.qo, &vk.qk])
        .points(&vk.qcp)
        .scalars(public)
        .points(&proof.lro)
        .finish();
    let (beta_hash, beta) = Challenge::new("beta", &gamma_hash).finish();
    let (alpha_hash, alpha) = Challenge::new("alpha", &beta_hash)
        .points(&proof.bsb22)
        .point(&proof.z)
        .finish();
    let (_, zeta) = Challenge::new("zeta", &alpha_hash).points(&proof.h).finish();

    let one = Scalar::one();
    let zeta_n = pow(&zeta, vk.n);
    let zh = zeta_n - one; // Z_H(ζ) = ζⁿ − 1
    if zh == Scalar::zero() {
        return Err(Error::DegenerateChallenge);
    }
    let inverse = |x: Scalar| Option::<Scalar>::from(x.invert()).ok_or(Error::DegenerateChallenge);
    let zh_over_n = zh * inverse(Scalar::from(vk.n))?;
    // L_row(ζ) = ω^row · Z_H(ζ) / (n · (ζ − ω^row))
    let lagrange = |row: u64| -> Result<Scalar, Error> {
        let w = pow(&vk.omega, row);
        Ok(w * zh_over_n * inverse(zeta - w)?)
    };

    // PI(ζ): the public inputs sit in the first rows, the hash of each commitment in its own row.
    let mut pi = Scalar::zero();
    for (row, x) in (0u64..).zip(public) {
        pi += lagrange(row)? * x;
    }
    for (row, c) in vk.commitment_rows.iter().zip(&proof.bsb22) {
        pi += lagrange(u64::from(vk.n_public) + row)? * hash_to_field(&c.to_uncompressed(), BSB22_DST);
    }

    let [lin, l, r, o, s1, s2] = proof.claims[..N_FIXED_CLAIMS] else {
        unreachable!("parse_proof reads at least N_FIXED_CLAIMS values")
    };
    let zw = proof.z_shifted;
    let alpha2_l0 = alpha.square() * lagrange(0)?;
    let perm = alpha * (l + beta * s1 + gamma) * (r + beta * s2 + gamma) * zw;

    // The linearised polynomial at ζ: −(PI(ζ) − α²L₀(ζ) + α(l+βs1+γ)(r+βs2+γ)(o+γ)z(ζω)).
    if lin != -(pi - alpha2_l0 + perm * (o + gamma)) {
        return Err(Error::AlgebraicRelation);
    }

    // Commitment to the linearised polynomial.
    let u = vk.coset_shift;
    let coeff_z = alpha2_l0
        - alpha
            * (l + beta * zeta + gamma)
            * (r + beta * u * zeta + gamma)
            * (o + beta * u.square() * zeta + gamma);
    let zeta_n2 = zeta_n * zeta.square(); // ζⁿ⁺², the distance between the three parts of H
    let mut terms = vec![
        (l, &vk.ql),
        (r, &vk.qr),
        (l * r, &vk.qm),
        (o, &vk.qo),
        (one, &vk.qk),
        (perm * beta, &vk.s[2]),
        (coeff_z, &proof.z),
        (-zh, &proof.h[0]),
        (-zh * zeta_n2, &proof.h[1]),
        (-zh * zeta_n2.square(), &proof.h[2]),
    ];
    terms.extend(proof.claims[N_FIXED_CLAIMS..].iter().copied().zip(&proof.bsb22));
    let lin_commitment = combine(terms);

    // Fold everything that is opened at ζ with powers of one more challenge.
    let mut opened = vec![
        &lin_commitment,
        &proof.lro[0],
        &proof.lro[1],
        &proof.lro[2],
        &vk.s[0],
        &vk.s[1],
    ];
    opened.extend(&vk.qcp);
    let (_, fold) = Challenge::new("gamma", &[])
        .scalars([&zeta])
        .points(opened.iter().copied())
        .scalars(&proof.claims)
        .scalars([&zw])
        .finish();
    let powers = || core::iter::successors(Some(one), |p| Some(p * fold));
    let commitment = combine(powers().zip(opened));
    let value = powers().zip(&proof.claims).map(|(p, v)| p * v).sum();

    let tau_g2 = G2Prepared::from(vk.tau_g2);
    if !opening_holds(&tau_g2, &commitment, &zeta, &value, &proof.opening) {
        return Err(Error::OpeningFailed("zeta"));
    }
    if !opening_holds(&tau_g2, &proof.z, &(zeta * vk.omega), &zw, &proof.shifted_opening) {
        return Err(Error::OpeningFailed("zeta*omega"));
    }
    Ok(())
}

/// What a receipt proves, in RISC0's terms. Each field is the digest's 32 bytes as RISC0 prints them
/// in hex (`Digest::as_bytes`).
///
/// Every field has to come from the caller, never from whoever delivered the proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statement {
    /// `ALLOWED_CONTROL_ROOT` of the RISC0 version the caller accepts.
    pub control_root: [u8; 32],
    /// The digest of the `ReceiptClaim`. It covers the guest's image ID and the journal, so compute it
    /// from the image ID the caller expects and the journal it is about to use.
    pub claim_digest: [u8; 32],
    /// `BLS_IDENTITY_CONTROL_ID` of the BLS fork for that RISC0 version.
    pub control_id: [u8; 32],
}

impl Statement {
    /// The circuit's five public inputs (PUBLIC_INPUTS.md): `[control_root_low, control_root_high,
    /// claim_digest_low, claim_digest_high, control_id]`. An error if `control_id` is not below the
    /// scalar field's order.
    pub fn public_inputs(&self) -> Result<[Scalar; 5], Error> {
        let (root_low, root_high) = split_digest(&self.control_root);
        let (claim_low, claim_high) = split_digest(&self.claim_digest);
        let control_id = Option::from(Scalar::from_bytes(&self.control_id))
            .ok_or(Error::BadScalar("control_id >= r"))?;
        Ok([root_low, root_high, claim_low, claim_high, control_id])
    }
}

/// RISC0's `split_digest`: the digest as a little-endian number, cut into its (low, high) 128 bits.
fn split_digest(digest: &[u8; 32]) -> (Scalar, Scalar) {
    let half = |bytes: &[u8]| {
        let mut b = [0u8; 64];
        b[..16].copy_from_slice(bytes);
        Scalar::from_bytes_wide(&b)
    };
    (half(&digest[..16]), half(&digest[16..]))
}

/// Checks that `proof_bytes` proves exactly `statement` under the verifying key `vk_bytes`. **The
/// recommended entry point.**
///
/// `vk_bytes` must be the key the caller trusts, not one that came with the proof.
pub fn verify_receipt(vk_bytes: &[u8], proof_bytes: &[u8], statement: &Statement) -> Result<(), Error> {
    let vk = parse_vk(vk_bytes)?;
    let proof = parse_proof(proof_bytes)?;
    verify(&vk, &proof, &statement.public_inputs()?)
}

/// Parses the three portable files and verifies.
///
/// **This checks the proof only, not the statement.** It accepts any valid proof with its own public
/// inputs, for example one of another program. Use [`verify_receipt`] unless `public_bytes` does not
/// come from whoever delivered the proof.
pub fn verify_portable(vk_bytes: &[u8], proof_bytes: &[u8], public_bytes: &[u8]) -> Result<(), Error> {
    let vk = parse_vk(vk_bytes)?;
    let proof = parse_proof(proof_bytes)?;
    let public = parse_public(public_bytes)?;
    verify(&vk, &proof, &public)
}
