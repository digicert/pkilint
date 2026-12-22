import base64
from os import path

import pytest
from pyasn1.codec.der import decoder, encoder
from pyasn1_alt_modules import rfc5280

from pkilint import loader
from pkilint.cabf import cabf_name, serverauth
from pkilint.pkix import certificate

_VALIDATOR_CLASS = cabf_name.PlaceNameStructuredDataValidator

_STRUCTURED_DATA = _VALIDATOR_CLASS.VALIDATION_PLACE_NAME_CONTAINS_STRUCTURED_DATA.code

_CLEAN_CERT_PATH = path.join(
    path.dirname(__file__),
    "..",
    "integration_certificate",
    "tls_br",
    "ov_final_certificate",
    "clean.crttest",
)


def _load_clean_certificate_der():
    with open(_CLEAN_CERT_PATH, "r", encoding="utf-8") as f:
        text = f.read()

    pem = text[: text.index("-----END CERTIFICATE-----")]
    b64 = "".join(
        line for line in pem.splitlines() if line and not line.startswith("-----")
    )

    return base64.b64decode(b64)


# Subject is O=Le Banque, L=Paris, ST=Paris, C=FR
_CLEAN_CERT_DER = _load_clean_certificate_der()


def _lint(replacements):
    """Lint the clean OV certificate with some subject attribute values replaced."""
    cert, _ = decoder.decode(_CLEAN_CERT_DER, asn1Spec=rfc5280.Certificate())

    for rdn in cert["tbsCertificate"]["subject"]["rdnSequence"]:
        for atv in rdn:
            new_value = replacements.get(atv["type"])

            if new_value is not None:
                value = rfc5280.X520name()
                value["utf8String"] = new_value
                atv["value"] = encoder.encode(value)

    b64 = base64.b64encode(encoder.encode(cert)).decode()
    pem = f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n"

    doc = loader.RFC5280CertificateDocumentLoader().load_pem_document(pem)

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


_PLACE_NAME_OIDS = [rfc5280.id_at_stateOrProvinceName, rfc5280.id_at_localityName]


def test_clean_certificate_passes():
    assert _lint({}) == []


@pytest.mark.parametrize("character", list('=:{};"|\\[]'))
@pytest.mark.parametrize("oid", _PLACE_NAME_OIDS)
def test_structured_data_character_flagged(oid, character):
    assert _lint({oid: f"Tokyo{character}JP"}) == [_STRUCTURED_DATA]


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
@pytest.mark.parametrize("oid", _PLACE_NAME_OIDS)
def test_place_name_passes(oid, value):
    assert _lint({oid: value}) == []


@pytest.mark.parametrize(
    "value",
    ["Braine-l&#039;Alleud", "Braine-l&#x27;Alleud", "Tyne &amp; Wear"],
)
@pytest.mark.parametrize("oid", _PLACE_NAME_OIDS)
def test_html_entity_delimiters_not_flagged(oid, value):
    assert _lint({oid: value}) == []


@pytest.mark.parametrize(
    "value",
    ["C&#61;JP", "&quot;Tokyo&quot;", "Braine-l&#039;Alleud; C=BE"],
)
@pytest.mark.parametrize("oid", _PLACE_NAME_OIDS)
def test_structured_data_with_html_entity_flagged(oid, value):
    assert _lint({oid: value}) == [_STRUCTURED_DATA]


def test_each_attribute_reported_separately():
    assert _lint(
        {
            rfc5280.id_at_stateOrProvinceName: "Tokyo, C=JP",
            rfc5280.id_at_localityName: '{"city": "Chiyoda"}',
        }
    ) == [_STRUCTURED_DATA, _STRUCTURED_DATA]


def test_other_attributes_not_checked():
    assert _lint({rfc5280.id_at_organizationName: "key=value"}) == []
