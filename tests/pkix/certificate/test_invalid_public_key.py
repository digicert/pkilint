import os

import pytest

from pkilint import loader, validation
from pkilint.pkix import certificate, name, extension
from pkilint.pkix.certificate import certificate_key
from pkilint.pkix.key import InvalidPublicKeyError
from pkilint.validation import ValidationFindingEncountered

_FIXTURE_DIR = os.path.join(
    os.path.dirname(__file__), "..", "..", "integration_certificate", "pkix"
)


def _load_decoded(filename):
    """Load a crafted certificate fixture and run the decoding validators."""
    path = os.path.join(_FIXTURE_DIR, filename)
    pem = open(path).read().split("-----END CERTIFICATE-----")[0] + (
        "-----END CERTIFICATE-----\n"
    )
    doc = loader.load_pem_certificate(pem, os.path.basename(path))
    doc.decode()

    decoding = certificate.create_pkix_certificate_validator_container(
        certificate.create_decoding_validators(
            name.ATTRIBUTE_TYPE_MAPPINGS, extension.EXTENSION_MAPPINGS
        ),
        [certificate.create_spki_validator_container([])],
    )
    decoding.validate(doc.root)
    return doc


@pytest.mark.parametrize(
    "filename",
    [
        "rsa_invalid_key_self_issued_no_aki.crttest",
        "rsa_negative_exponent_self_issued_no_aki.crttest",
    ],
)
def test_public_key_object_raises_invalid_public_key(filename):
    doc = _load_decoded(filename)
    with pytest.raises(InvalidPublicKeyError):
        _ = doc.public_key_object


@pytest.mark.parametrize(
    "filename",
    [
        "rsa_invalid_key_self_issued_no_aki.crttest",
        "rsa_negative_exponent_self_issued_no_aki.crttest",
    ],
)
def test_is_self_signed_is_false_for_invalid_key(filename):
    doc = _load_decoded(filename)
    # Must not raise; an invalid key cannot be a valid self-signature.
    assert doc.is_self_signed is False


def test_signature_verification_reports_invalid_issuer_key():
    # Issuer certificate carries an invalid public key; the subject can be any
    # certificate. The validator must report the invalid-key error, not raise.
    collection = {}
    ldr = loader.RFC5280CertificateDocumentLoader()

    def _pem(filename):
        path = os.path.join(_FIXTURE_DIR, filename)
        return open(path).read().split("-----END CERTIFICATE-----")[0] + (
            "-----END CERTIFICATE-----\n"
        )

    issuer = ldr.load_pem_document(
        _pem("rsa_invalid_key_self_issued_no_aki.crttest"), "issuer", None, collection
    )
    subject = ldr.load_pem_document(
        _pem("rsa_self_signed_rsassapss_sig.crttest"), "subject", None, collection
    )
    collection["issuer"] = issuer
    collection["subject"] = subject
    issuer.decode()
    subject.decode()

    decoding = certificate.create_pkix_certificate_validator_container(
        certificate.create_decoding_validators(
            name.ATTRIBUTE_TYPE_MAPPINGS, extension.EXTENSION_MAPPINGS
        ),
        [certificate.create_spki_validator_container([])],
    )
    decoding.validate(issuer.root)
    decoding.validate(subject.root)

    v = certificate_key.SubjectSignatureVerificationValidator(
        tbs_node_retriever=lambda n: n.navigate("^.tbsCertificate"),
        path="certificate.signature",
    )
    sig_node = subject.root.navigate("signature")
    assert v.match(sig_node)
    with pytest.raises(ValidationFindingEncountered) as e:
        v.validate(sig_node)
    assert e.value.finding == v.VALIDATION_INVALID_PUBLIC_KEY


def test_is_self_signed_is_false_for_certificate_cryptography_rejects():
    # A self-issued CA whose validity time pyasn1 accepts but cryptography
    # rejects. is_self_signed must not raise; the signature cannot be verified.
    doc = _load_decoded("malformed_validity_self_issued_no_aki.crttest")
    assert doc.is_self_signed is False
