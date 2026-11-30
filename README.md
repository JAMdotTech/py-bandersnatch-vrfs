# py-bandersnatch-vrfs

Python bindings for the Bandersnatch suite in [ark-vrf](https://github.com/davxy/ark-vrf).
Version 0.7 uses Bandersnatch draft 35 and targets JAM Graypaper 0.8.1.

Use `secret_from_seed` with a 32-byte seed. `thin_vrf_sign` returns the
96-byte output and proof, and `thin_vrf_verify` returns the 32-byte VRF
output hash. `RingContext` signs and verifies 784-byte ring signatures and
exposes the 144-byte commitment.

## Ring capacity

```python
from bandersnatch_vrfs import RingContext

# Existing behavior: choose the proof domain from the number of supplied keys.
context = RingContext(ring_data, public_keys)

# Keep the same proof domain as the member list grows or shrinks.
context = RingContext(ring_data, public_keys, ring_capacity=1023)
```

`ring_capacity` is an optional, keyword-only, non-negative integer. Omitting it
or passing `None` uses `len(public_keys)`, preserving the existing behavior.
It must be at least the number of supplied keys and fit the supplied structured
reference string (`ring_data`); otherwise construction raises `ValueError`.
Malformed `ring_data` also raises `ValueError`. Negative or out-of-range integers
raise `OverflowError` during argument conversion.

The capacity selects the native proof domain, which rounds up to a supported
size. Different capacities can therefore select the same domain. Unused
positions are filled internally with the native library's padding point;
callers do not need to construct a padded key list or hard-code a curve point.
The commitment depends on the supplied keys and their order. An invalid
validator key occupies its position using the draft-35 padding point.

Signing indices refer only to the supplied `public_keys`. An index at or beyond
`len(public_keys)` raises `ValueError`, even if it fits the requested capacity.
Proofs made for a ring require verification with the same keys, order, and proof
domain. In particular, a larger capacity may change the domain and commitment.

Applications choose the required capacity and enforce their own membership
rules. For example, a JAM client can pass its profile's maximum validator count
while supplying only the current validator keys. The binding does not select a
JAM profile or treat padding positions as validators.

## Installation

Source builds require Rust 1.90 or newer. The CPython build matrix covers
Python 3.11 through 3.15.

### Compile for local development

```
pip install -r requirements.txt
maturin develop
```
### Build wheels
```
pip install -r requirements.txt

# Build local OS wheel
maturin build --release

# Build manylinux1 wheel
docker run --rm -v $(pwd):/io ghcr.io/pyo3/maturin build --release

```
