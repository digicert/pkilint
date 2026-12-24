import pytest
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280

from pkilint.pkix.certificate.certificate_key import (
    ObsoletePublicKeyAlgorithmValidator,
)
from pkilint.validation import ValidationFindingEncountered
from tests import util


# see https://github.com/IETF-Hackathon/pqc-certificates/blob/fe32cb80440b952f93e72a2fae37fe7d0f0e86b9/docs/oid_mapping.md
@pytest.mark.parametrize(
    "oid",
    [
        "1.3.6.1.4.1.2.267.12.4.4",  # ML-DSA-44-ipd
        "1.3.6.1.4.1.2.267.12.6.5",  # ML-DSA-65-ipd
        "1.3.6.1.4.1.2.267.12.8.7",  # ML-DSA-87-ipd
    ],
)
def test_mldsa_ipd_algorithm_present(oid):
    spki_pdu = rfc5280.SubjectPublicKeyInfo()
    spki_pdu["algorithm"]["algorithm"] = oid
    spki_pdu["subjectPublicKey"] = univ.BitString(hexValue="00")

    spki = util.create_document(spki_pdu)

    validator = ObsoletePublicKeyAlgorithmValidator()

    assert validator.match(spki)

    with pytest.raises(ValidationFindingEncountered) as e:
        validator.validate(spki)

    assert e.value.finding == validator.VALIDATION_IPD_ALGORITHM_PRESENT
