"""Composite ML-DSA for use in X.509 Public Key Infrastructure (RFC 10073).

A composite public key is the ML-DSA public key followed by the public key of the
traditional component, and a composite signature value is the ML-DSA signature
followed by the traditional signature (Section 4). Both are carried in their BIT
STRING without further encoding (Section 5.1), and the parameters of the
AlgorithmIdentifier are absent (Section 5.3).
"""

import enum
import typing

from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280

from pkilint import document
from pkilint.nist.asn1 import fips_204

id_alg = rfc5280.id_pkix + (6,)

# Section 8.2

id_MLDSA44_RSA2048_PSS_SHA256 = id_alg + (37,)

id_MLDSA44_RSA2048_PKCS15_SHA256 = id_alg + (38,)

id_MLDSA44_Ed25519_SHA512 = id_alg + (39,)

id_MLDSA44_ECDSA_P256_SHA256 = id_alg + (40,)

id_MLDSA65_RSA3072_PSS_SHA512 = id_alg + (41,)

id_MLDSA65_RSA3072_PKCS15_SHA512 = id_alg + (42,)

id_MLDSA65_RSA4096_PSS_SHA512 = id_alg + (43,)

id_MLDSA65_RSA4096_PKCS15_SHA512 = id_alg + (44,)

id_MLDSA65_ECDSA_P256_SHA512 = id_alg + (45,)

id_MLDSA65_ECDSA_P384_SHA512 = id_alg + (46,)

id_MLDSA65_ECDSA_brainpoolP256r1_SHA512 = id_alg + (47,)

id_MLDSA65_Ed25519_SHA512 = id_alg + (48,)

id_MLDSA87_ECDSA_P384_SHA512 = id_alg + (49,)

id_MLDSA87_ECDSA_brainpoolP384r1_SHA512 = id_alg + (50,)

id_MLDSA87_Ed448_SHAKE256 = id_alg + (51,)

id_MLDSA87_RSA3072_PSS_SHA512 = id_alg + (52,)

id_MLDSA87_RSA4096_PSS_SHA512 = id_alg + (53,)

id_MLDSA87_ECDSA_P521_SHA512 = id_alg + (54,)


class TraditionalAlgorithm(enum.Enum):
    RSA = enum.auto()
    ECDSA = enum.auto()
    ED25519 = enum.auto()
    ED448 = enum.auto()


class CompositeAlgorithm(typing.NamedTuple):
    name: str
    mldsa_public_key_size: int
    mldsa_signature_size: int
    traditional: TraditionalAlgorithm
    # the modulus size in bits for RSA, the curve name for ECDSA, and None for EdDSA
    traditional_parameter: typing.Union[int, str, None] = None


# The sizes in octets of the ML-DSA public key and signature (Section 4, Table 1, and
# FIPS 204, Table 2)
_ML_DSA_44 = (fips_204.ML_DSA_44_PublicKeySize, 2420)
_ML_DSA_65 = (fips_204.ML_DSA_65_PublicKeySize, 3309)
_ML_DSA_87 = (fips_204.ML_DSA_87_PublicKeySize, 4627)

# Section 6
COMPOSITE_ALGORITHMS = {
    id_MLDSA44_RSA2048_PSS_SHA256: CompositeAlgorithm(
        "id-MLDSA44-RSA2048-PSS-SHA256", *_ML_DSA_44, TraditionalAlgorithm.RSA, 2048
    ),
    id_MLDSA44_RSA2048_PKCS15_SHA256: CompositeAlgorithm(
        "id-MLDSA44-RSA2048-PKCS15-SHA256", *_ML_DSA_44, TraditionalAlgorithm.RSA, 2048
    ),
    id_MLDSA44_Ed25519_SHA512: CompositeAlgorithm(
        "id-MLDSA44-Ed25519-SHA512", *_ML_DSA_44, TraditionalAlgorithm.ED25519
    ),
    id_MLDSA44_ECDSA_P256_SHA256: CompositeAlgorithm(
        "id-MLDSA44-ECDSA-P256-SHA256", *_ML_DSA_44, TraditionalAlgorithm.ECDSA, "P-256"
    ),
    id_MLDSA65_RSA3072_PSS_SHA512: CompositeAlgorithm(
        "id-MLDSA65-RSA3072-PSS-SHA512", *_ML_DSA_65, TraditionalAlgorithm.RSA, 3072
    ),
    id_MLDSA65_RSA3072_PKCS15_SHA512: CompositeAlgorithm(
        "id-MLDSA65-RSA3072-PKCS15-SHA512", *_ML_DSA_65, TraditionalAlgorithm.RSA, 3072
    ),
    id_MLDSA65_RSA4096_PSS_SHA512: CompositeAlgorithm(
        "id-MLDSA65-RSA4096-PSS-SHA512", *_ML_DSA_65, TraditionalAlgorithm.RSA, 4096
    ),
    id_MLDSA65_RSA4096_PKCS15_SHA512: CompositeAlgorithm(
        "id-MLDSA65-RSA4096-PKCS15-SHA512", *_ML_DSA_65, TraditionalAlgorithm.RSA, 4096
    ),
    id_MLDSA65_ECDSA_P256_SHA512: CompositeAlgorithm(
        "id-MLDSA65-ECDSA-P256-SHA512", *_ML_DSA_65, TraditionalAlgorithm.ECDSA, "P-256"
    ),
    id_MLDSA65_ECDSA_P384_SHA512: CompositeAlgorithm(
        "id-MLDSA65-ECDSA-P384-SHA512", *_ML_DSA_65, TraditionalAlgorithm.ECDSA, "P-384"
    ),
    id_MLDSA65_ECDSA_brainpoolP256r1_SHA512: CompositeAlgorithm(
        "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
        *_ML_DSA_65,
        TraditionalAlgorithm.ECDSA,
        "brainpoolP256r1",
    ),
    id_MLDSA65_Ed25519_SHA512: CompositeAlgorithm(
        "id-MLDSA65-Ed25519-SHA512", *_ML_DSA_65, TraditionalAlgorithm.ED25519
    ),
    id_MLDSA87_ECDSA_P384_SHA512: CompositeAlgorithm(
        "id-MLDSA87-ECDSA-P384-SHA512", *_ML_DSA_87, TraditionalAlgorithm.ECDSA, "P-384"
    ),
    id_MLDSA87_ECDSA_brainpoolP384r1_SHA512: CompositeAlgorithm(
        "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
        *_ML_DSA_87,
        TraditionalAlgorithm.ECDSA,
        "brainpoolP384r1",
    ),
    id_MLDSA87_Ed448_SHAKE256: CompositeAlgorithm(
        "id-MLDSA87-Ed448-SHAKE256", *_ML_DSA_87, TraditionalAlgorithm.ED448
    ),
    id_MLDSA87_RSA3072_PSS_SHA512: CompositeAlgorithm(
        "id-MLDSA87-RSA3072-PSS-SHA512", *_ML_DSA_87, TraditionalAlgorithm.RSA, 3072
    ),
    id_MLDSA87_RSA4096_PSS_SHA512: CompositeAlgorithm(
        "id-MLDSA87-RSA4096-PSS-SHA512", *_ML_DSA_87, TraditionalAlgorithm.RSA, 4096
    ),
    id_MLDSA87_ECDSA_P521_SHA512: CompositeAlgorithm(
        "id-MLDSA87-ECDSA-P521-SHA512", *_ML_DSA_87, TraditionalAlgorithm.ECDSA, "P-521"
    ),
}

COMPOSITE_MLDSA_OIDS = set(COMPOSITE_ALGORITHMS.keys())

# The key is the raw concatenation of the two components' keys, so it is mapped as an
# OCTET STRING without a size constraint; CompositeMlDsaPublicKeyValidator checks it.
ALGORITHM_OID_TO_KEY_MAPPINGS = {k: univ.OctetString() for k in COMPOSITE_MLDSA_OIDS}

ALGORITHM_OID_TO_PARAMETER_MAPPINGS = {
    k: document.ValueDecoder.VALUE_NODE_ABSENT for k in COMPOSITE_MLDSA_OIDS
}
