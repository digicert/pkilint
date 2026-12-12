import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pkilint import loader
from pkilint.cabf import serverauth
from pkilint.cabf.serverauth import serverauth_name
from pkilint.pkix import certificate

_VALIDATOR_CLASS = serverauth_name.PlaceNameStructuredDataValidator

_STRUCTURED_DATA = _VALIDATOR_CLASS.VALIDATION_PLACE_NAME_CONTAINS_STRUCTURED_DATA.code

_KEY = ec.generate_private_key(ec.SECP256R1())


def _lint(attributes):
    name = x509.Name(
        [x509.NameAttribute(NameOID.COUNTRY_NAME, "JP")]
        + [x509.NameAttribute(oid, value) for oid, value in attributes]
        + [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Certs R Us")]
    )
    now = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(_KEY.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=90))
        .sign(_KEY, hashes.SHA256())
    )

    doc = loader.RFC5280CertificateDocumentLoader().load_pem_document(
        cert.public_bytes(serialization.Encoding.PEM).decode()
    )

    validator = certificate.create_pkix_certificate_validator_container(
        serverauth.create_decoding_validators(),
        [certificate.create_subject_validator_container([_VALIDATOR_CLASS()])],
    )

    return [
        fd.finding.code
        for r in validator.validate(doc.root)
        for fd in r.finding_descriptions
        if r.validator.name == _VALIDATOR_CLASS.__name__
    ]


@pytest.mark.parametrize("character", list('=:{};"|\\[]'))
@pytest.mark.parametrize("oid", [NameOID.STATE_OR_PROVINCE_NAME, NameOID.LOCALITY_NAME])
def test_structured_data_character_flagged(oid, character):
    assert _lint([(oid, f"Tokyo{character}JP")]) == [_STRUCTURED_DATA]


@pytest.mark.parametrize(
    "value",
    [
        "Tokyo",
        "Washington, D.C.",
        "Saint-Jean-d'Angély",
        "Braine-l'Alleud",
        "St. John's",
        "Île-de-France",
        "Rio de Janeiro (RJ)",
        "東京都",
    ],
)
@pytest.mark.parametrize("oid", [NameOID.STATE_OR_PROVINCE_NAME, NameOID.LOCALITY_NAME])
def test_place_name_passes(oid, value):
    assert _lint([(oid, value)]) == []


def test_each_attribute_reported_separately():
    assert _lint(
        [
            (NameOID.STATE_OR_PROVINCE_NAME, "Tokyo, C=JP"),
            (NameOID.LOCALITY_NAME, '{"city": "Chiyoda"}'),
        ]
    ) == [_STRUCTURED_DATA, _STRUCTURED_DATA]


def test_other_attributes_not_checked():
    assert _lint([(NameOID.STATE_OR_PROVINCE_NAME, "Tokyo")]) == []
    assert (
        _lint(
            [
                (NameOID.STATE_OR_PROVINCE_NAME, "Tokyo"),
                (NameOID.ORGANIZATIONAL_UNIT_NAME, "key=value"),
            ]
        )
        == []
    )
