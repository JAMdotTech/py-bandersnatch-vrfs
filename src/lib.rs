use ark_vrf::reexports::ark_ec::AffineRepr;
use ark_vrf::reexports::ark_serialize::{self, CanonicalDeserialize, CanonicalSerialize};
use ark_vrf::suites::bandersnatch::{
    BandersnatchSha512Ell2, Input, Output, PcsParams, Public, RingCommitment, RingProof, RingSetup,
    Secret, ThinProof, VrfIo,
};
use ark_vrf::CanonicalDeserializeExact;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct ThinVrfSignature {
    output: Output,
    proof: ThinProof,
}

#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct RingVrfSignature {
    output: Output,
    proof: RingProof,
}

fn decode_secret(bytes: &[u8]) -> PyResult<Secret> {
    let secret = Secret::deserialize_compressed_exact(bytes)
        .map_err(|_| PyValueError::new_err("Invalid secret key"))?;
    if secret.public().point().is_zero() {
        return Err(PyValueError::new_err("Invalid secret key"));
    }
    Ok(secret)
}

fn input_point(data: &[u8]) -> PyResult<Input> {
    Input::new(data).map_err(|_| PyValueError::new_err("Invalid VRF input"))
}

fn encode(value: &impl CanonicalSerialize) -> PyResult<Vec<u8>> {
    let mut bytes = Vec::new();
    value
        .serialize_compressed(&mut bytes)
        .map_err(|_| PyValueError::new_err("Could not encode VRF data"))?;
    Ok(bytes)
}

/// A Bandersnatch draft-35 ring with a selectable proof domain.
#[pyclass]
struct RingContext {
    setup: RingSetup,
    ring: Vec<Public>,
    commitment: RingCommitment,
}

#[pymethods]
impl RingContext {
    #[new]
    #[pyo3(signature = (ring_data, ring_public_keys, *, ring_capacity = None))]
    fn new(
        ring_data: &[u8],
        ring_public_keys: Vec<Vec<u8>>,
        ring_capacity: Option<usize>,
    ) -> PyResult<Self> {
        let capacity = ring_capacity.unwrap_or(ring_public_keys.len());
        if capacity < ring_public_keys.len() {
            return Err(PyValueError::new_err(
                "ring_capacity must be at least the number of public keys",
            ));
        }

        let params =
            PcsParams::deserialize_uncompressed_unchecked_exact(ring_data).map_err(|_| {
                PyValueError::new_err("Invalid ring_data: cannot decode PCS parameters")
            })?;
        let capacity_error =
            || PyValueError::new_err("ring_data does not support the requested ring_capacity");
        let maximum = ark_vrf::ring::max_ring_size_from_pcs_domain_size::<BandersnatchSha512Ell2>(
            params.powers_in_g1.len(),
        )
        .ok_or_else(capacity_error)?;
        if capacity > maximum || params.powers_in_g2.len() < 2 {
            return Err(capacity_error());
        }

        let setup = RingSetup::from_pcs_params(capacity, params).map_err(|_| capacity_error())?;
        // GP Appendix G substitutes the suite's padding for an invalid validator key.
        let ring: Vec<_> = ring_public_keys
            .iter()
            .map(|bytes| {
                Public::deserialize_compressed_exact(bytes)
                    .ok()
                    .filter(|key| !key.point().is_zero())
                    .unwrap_or_else(Public::padding)
            })
            .collect();
        let commitment = setup
            .verifier_key(&ring)
            .map_err(|_| PyValueError::new_err("Invalid ring members"))?
            .commitment();
        Ok(Self {
            setup,
            ring,
            commitment,
        })
    }

    #[getter]
    fn commitment(&self, py: Python<'_>) -> PyResult<Py<PyBytes>> {
        Ok(PyBytes::new(py, &encode(&self.commitment)?).into())
    }

    fn ring_vrf_sign(
        &self,
        py: Python<'_>,
        prover_key_index: usize,
        secret_key: &[u8],
        vrf_input_data: &[u8],
        aux_data: &[u8],
    ) -> PyResult<Py<PyBytes>> {
        let public = self.ring.get(prover_key_index).ok_or_else(|| {
            PyValueError::new_err("prover_key_index must refer to a supplied public key")
        })?;
        let signature = py.detach(|| {
            let secret = decode_secret(secret_key)?;
            if secret.public().point() != public.point() {
                return Err(PyValueError::new_err(
                    "Secret key does not match the ring member",
                ));
            }
            let io = secret.vrf_io(input_point(vrf_input_data)?);
            let key = self
                .setup
                .prover_key(&self.ring)
                .map_err(|_| PyValueError::new_err("Invalid ring members"))?;
            let prover = self.setup.ring_context().ring_prover(key, prover_key_index);
            let proof = secret.prove_ring(io, aux_data, &prover);
            encode(&RingVrfSignature {
                output: io.output,
                proof,
            })
        })?;
        Ok(PyBytes::new(py, &signature).into())
    }

    fn ring_vrf_verify(
        &self,
        py: Python<'_>,
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
    ) -> PyResult<Py<PyBytes>> {
        let output = py.detach(|| {
            let signature = RingVrfSignature::deserialize_compressed_exact(signature)
                .map_err(|_| PyValueError::new_err("Invalid signature"))?;
            let io = VrfIo {
                input: input_point(vrf_input_data)?,
                output: signature.output,
            };
            let key = self
                .setup
                .verifier_key_from_commitment(self.commitment.clone());
            let verifier = self.setup.ring_context().ring_verifier(key);
            signature
                .proof
                .verify(io, aux_data, &verifier)
                .map_err(|_| PyValueError::new_err("Verification error"))?;
            Ok::<_, PyErr>(io.output.hash::<32>())
        })?;
        Ok(PyBytes::new(py, &output).into())
    }
}

#[pyfunction]
fn thin_vrf_sign(
    secret_key: &[u8],
    vrf_input_data: &[u8],
    aux_data: &[u8],
    py: Python<'_>,
) -> PyResult<Py<PyBytes>> {
    let signature = py.detach(|| {
        let secret = decode_secret(secret_key)?;
        let io = secret.vrf_io(input_point(vrf_input_data)?);
        let proof = secret.prove_thin(io, aux_data);
        encode(&ThinVrfSignature {
            output: io.output,
            proof,
        })
    })?;
    Ok(PyBytes::new(py, &signature).into())
}

#[pyfunction]
fn thin_vrf_verify(
    public_key: &[u8],
    vrf_input_data: &[u8],
    aux_data: &[u8],
    signature: &[u8],
    py: Python<'_>,
) -> PyResult<Py<PyBytes>> {
    let output = py.detach(|| {
        let public = Public::deserialize_compressed_exact(public_key)
            .map_err(|_| PyValueError::new_err("Invalid public key"))?;
        let signature = ThinVrfSignature::deserialize_compressed_exact(signature)
            .map_err(|_| PyValueError::new_err("Invalid signature"))?;
        let io = VrfIo {
            input: input_point(vrf_input_data)?,
            output: signature.output,
        };
        public
            .verify_thin(io, aux_data, &signature.proof)
            .map_err(|_| PyValueError::new_err("Verification error"))?;
        Ok::<_, PyErr>(io.output.hash::<32>())
    })?;
    Ok(PyBytes::new(py, &output).into())
}

#[pyfunction]
fn vrf_output(secret_key: &[u8], vrf_input_data: &[u8], py: Python<'_>) -> PyResult<Py<PyBytes>> {
    let output = decode_secret(secret_key)?
        .output(input_point(vrf_input_data)?)
        .hash::<32>();
    Ok(PyBytes::new(py, &output).into())
}

#[pyfunction]
fn secret_from_seed(seed: &[u8], py: Python<'_>) -> PyResult<Py<PyBytes>> {
    let seed = seed
        .try_into()
        .map_err(|_| PyValueError::new_err("Bandersnatch seeds must contain 32 bytes"))?;
    Ok(PyBytes::new(py, &encode(&Secret::from_seed(seed))?).into())
}

#[pyfunction]
fn public_from_secret(secret_key: &[u8], py: Python<'_>) -> PyResult<Py<PyBytes>> {
    Ok(PyBytes::new(py, &encode(&decode_secret(secret_key)?.public())?).into())
}

#[pymodule]
fn bandersnatch_vrfs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(thin_vrf_sign, m)?)?;
    m.add_function(wrap_pyfunction!(thin_vrf_verify, m)?)?;
    m.add_function(wrap_pyfunction!(vrf_output, m)?)?;
    m.add_function(wrap_pyfunction!(secret_from_seed, m)?)?;
    m.add_function(wrap_pyfunction!(public_from_secret, m)?)?;
    m.add_class::<RingContext>()?;
    Ok(())
}
