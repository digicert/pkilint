import pytest
from pyasn1.codec.der.encoder import encode
from pyasn1_alt_modules import rfc5280

from pkilint import document, validation
from pkilint.pkix.certificate import certificate_extension
from pkilint.pkix.certificate.certificate_extension import BasicConstraintsValidator
from pkilint.validation import ValidationFindingEncountered
from tests import util


def create_extension_with_value(oid, value_pdu, critical=False):
    ext_pdu = rfc5280.Extension()
    ext_pdu["extnID"] = oid
    ext_pdu["critical"] = critical

    value_der = encode(value_pdu)

    ext_pdu["extnValue"] = value_der

    ext = util.create_document(ext_pdu)

    name = document.get_node_name_for_pdu(value_pdu)

    value = document.PDUNode(ext.document, name, value_pdu, ext.children["extnValue"])

    ext.children["extnValue"].children[name] = value

    return value


def test_basic_constraints_notcritical_ca():
    bc_pdu = rfc5280.BasicConstraints()
    bc_pdu["cA"] = True

    bc = create_extension_with_value(rfc5280.id_ce_basicConstraints, bc_pdu)

    validator = BasicConstraintsValidator()

    assert validator.match(bc)

    with pytest.raises(ValidationFindingEncountered) as e:
        validator.validate(bc)

    assert e.value.finding == validator.VALIDATION_NOT_CRITICAL


def test_basic_constraints_not_ca_with_pathlen():
    bc_pdu = rfc5280.BasicConstraints()
    bc_pdu["cA"] = False
    bc_pdu["pathLenConstraint"] = 0

    bc = create_extension_with_value(rfc5280.id_ce_basicConstraints, bc_pdu)

    validator = BasicConstraintsValidator()

    assert validator.match(bc)

    with pytest.raises(ValidationFindingEncountered) as e:
        validator.validate(bc)

    assert e.value.finding == validator.VALIDATION_ILLEGAL_PATHLEN_SET


def _ee_extension_presence_test(ext_oid, validator, expected_finding):
    class Cert:
        @property
        def is_ca(self):
            return False

    ext = rfc5280.Extension()
    ext["extnID"] = ext_oid
    ext["extnValue"] = b""

    # noinspection PyTypeChecker
    node = document.PDUNode(Cert(), "ext", ext, None)

    assert validator.match(node)

    with pytest.raises(validation.ValidationFindingEncountered) as e:
        validator.validate(node)

    assert e.value.finding == expected_finding


def test_ee_policy_mappings_presence():
    _ee_extension_presence_test(
        rfc5280.id_ce_policyMappings,
        certificate_extension.PolicyMappingsPresenceValidator(),
        certificate_extension.PolicyMappingsPresenceValidator.VALIDATION_EE_POLICY_MAPPINGS_PRESENT,
    )


def test_ee_policy_constaints_presence():
    _ee_extension_presence_test(
        rfc5280.id_ce_policyConstraints,
        certificate_extension.PolicyConstraintsPresenceValidator(),
        certificate_extension.PolicyConstraintsPresenceValidator.VALIDATION_EE_POLICY_CONSTRAINTS_PRESENT,
    )


def test_ee_inhibit_anypolicy_presence():
    _ee_extension_presence_test(
        rfc5280.id_ce_inhibitAnyPolicy,
        certificate_extension.InhibitAnyPolicyPresenceValidator(),
        certificate_extension.InhibitAnyPolicyPresenceValidator.VALIDATION_EE_INHIBIT_ANYPOLICY_PRESENT,
    )


def test_issuer_alt_name_critical():
    gns = rfc5280.GeneralNames()

    gn = rfc5280.GeneralName()
    gn["dNSName"] = "foo.com"
    gns.append(gn)

    ext = rfc5280.Extension()
    ext["extnID"] = rfc5280.id_ce_issuerAltName
    ext["critical"] = True
    ext["extnValue"] = encode(gns)

    ext_node = document.PDUNode(None, "ext", ext, None)

    validator = certificate_extension.IssuerAlternativeNameCriticalityValidator()

    assert validator.match(ext_node)

    with pytest.raises(validation.ValidationFindingEncountered) as e:
        validator.validate(ext_node)

    assert (
        e.value.finding
        == certificate_extension.IssuerAlternativeNameCriticalityValidator.VALIDATION_ISSUER_ALT_NAME_CRITICAL
    )


def _create_rdn_sequence(cn: str) -> rfc5280.RDNSequence:
    atv = rfc5280.AttributeTypeAndValue()
    atv["type"] = rfc5280.id_at_commonName
    atv["value"] = encode(rfc5280.X520CommonName()["utf8String"].clone(cn))

    rdn = rfc5280.RelativeDistinguishedName()
    rdn[0] = atv

    rdn_seq = rfc5280.RDNSequence()
    rdn_seq[0] = rdn
    return rdn_seq


def _create_cert_with_crldp(issuer_cn: str, dp_pdu: rfc5280.DistributionPoint):
    crldp = rfc5280.CRLDistributionPoints()
    crldp[0] = dp_pdu

    ext = rfc5280.Extension()
    ext["extnID"] = rfc5280.id_ce_cRLDistributionPoints
    ext["critical"] = False
    ext["extnValue"] = encode(crldp)

    exts = rfc5280.Extensions()
    exts[0] = ext

    issuer = rfc5280.Name()
    issuer["rdnSequence"] = _create_rdn_sequence(issuer_cn)

    cert_root = util.create_document(rfc5280.Certificate())
    tbs_node = document.PDUNode(
        cert_root.document, "tbsCertificate", rfc5280.TBSCertificate(), cert_root
    )
    cert_root.children["tbsCertificate"] = tbs_node

    issuer_node = document.PDUNode(cert_root.document, "issuer", issuer, tbs_node)
    tbs_node.children["issuer"] = issuer_node

    exts_node = document.PDUNode(cert_root.document, "extensions", exts, tbs_node)
    tbs_node.children["extensions"] = exts_node

    ext_value_node = exts_node.navigate("0.extnValue")
    crldp_name = document.get_node_name_for_pdu(crldp)
    crldp_node = document.PDUNode(cert_root.document, crldp_name, crldp, ext_value_node)
    ext_value_node.children[crldp_name] = crldp_node

    return crldp_node.children["0"]


def test_crldp_crl_issuer_matches_cert_issuer_with_dp():
    dp = rfc5280.DistributionPoint()
    dp_gn = rfc5280.GeneralName()
    dp_gn["uniformResourceIdentifier"] = "http://crl.example.com/ca.crl"
    dp["distributionPoint"]["fullName"][0] = dp_gn

    gn = rfc5280.GeneralName()
    gn["directoryName"]["rdnSequence"] = _create_rdn_sequence("Atos TrustedRoot 2011")
    dp["cRLIssuer"][0] = gn

    dp_node = _create_cert_with_crldp("Atos TrustedRoot 2011", dp)
    validator = certificate_extension.DistributionPointCrlIssuerValidator()

    assert validator.match(dp_node)

    result = validator.validate(dp_node)
    findings = [fd.finding for fd in result.finding_descriptions]
    assert findings == [validator.VALIDATION_CRL_ISSUER_SAME_AS_CERT_ISSUER]


def test_crldp_crl_issuer_matches_cert_issuer_missing_dp():
    dp = rfc5280.DistributionPoint()
    gn = rfc5280.GeneralName()
    gn["directoryName"]["rdnSequence"] = _create_rdn_sequence("Atos TrustedRoot 2011")
    dp["cRLIssuer"][0] = gn

    dp_node = _create_cert_with_crldp("Atos TrustedRoot 2011", dp)
    validator = certificate_extension.DistributionPointCrlIssuerValidator()

    assert validator.match(dp_node)

    result = validator.validate(dp_node)
    findings = [fd.finding for fd in result.finding_descriptions]
    assert findings == [
        validator.VALIDATION_CRL_ISSUER_SAME_AS_CERT_ISSUER,
        validator.VALIDATION_MISSING_DISTRIBUTION_POINT,
    ]


def test_crldp_crl_issuer_matches_cert_issuer_second_general_name():
    dp = rfc5280.DistributionPoint()
    dp_gn = rfc5280.GeneralName()
    dp_gn["uniformResourceIdentifier"] = "http://crl.example.com/ca.crl"
    dp["distributionPoint"]["fullName"][0] = dp_gn

    gn0 = rfc5280.GeneralName()
    gn0["directoryName"]["rdnSequence"] = _create_rdn_sequence("Other CRL Issuer")
    gn1 = rfc5280.GeneralName()
    gn1["directoryName"]["rdnSequence"] = _create_rdn_sequence("Atos TrustedRoot 2011")
    dp["cRLIssuer"][0] = gn0
    dp["cRLIssuer"][1] = gn1

    dp_node = _create_cert_with_crldp("Atos TrustedRoot 2011", dp)
    validator = certificate_extension.DistributionPointCrlIssuerValidator()

    assert validator.match(dp_node)

    result = validator.validate(dp_node)
    findings = [fd.finding for fd in result.finding_descriptions]
    assert findings == [validator.VALIDATION_CRL_ISSUER_SAME_AS_CERT_ISSUER]


def test_crldp_crl_issuer_differs_from_cert_issuer():
    dp = rfc5280.DistributionPoint()
    gn = rfc5280.GeneralName()
    gn["directoryName"]["rdnSequence"] = _create_rdn_sequence("Indirect CRL Issuer")
    dp["cRLIssuer"][0] = gn

    dp_node = _create_cert_with_crldp("Atos TrustedRoot 2011", dp)
    validator = certificate_extension.DistributionPointCrlIssuerValidator()

    assert validator.match(dp_node)
    assert validator.validate(dp_node) is None


def test_crldp_crl_issuer_non_directory_name():
    dp = rfc5280.DistributionPoint()
    gn = rfc5280.GeneralName()
    gn["dNSName"] = "crl.example.com"
    dp["cRLIssuer"][0] = gn

    dp_node = _create_cert_with_crldp("Atos TrustedRoot 2011", dp)
    validator = certificate_extension.DistributionPointCrlIssuerValidator()

    assert validator.match(dp_node)
    assert validator.validate(dp_node) is None


def test_crldp_no_crl_issuer():
    dp = rfc5280.DistributionPoint()
    gn = rfc5280.GeneralName()
    gn["uniformResourceIdentifier"] = "http://crl.example.com/ca.crl"
    dp["distributionPoint"]["fullName"][0] = gn

    dp_node = _create_cert_with_crldp("Atos TrustedRoot 2011", dp)
    validator = certificate_extension.DistributionPointCrlIssuerValidator()

    assert validator.match(dp_node)
    assert validator.validate(dp_node) is None


@pytest.mark.parametrize(
    "ext_oid,critical,validator,expected_finding",
    [
        (
            rfc5280.id_ce_policyConstraints,
            False,
            certificate_extension.PolicyConstraintsCriticalityValidator(),
            certificate_extension.PolicyConstraintsCriticalityValidator.VALIDATION_POLICY_CONSTRAINTS_NOT_CRITICAL,
        ),
        (
            rfc5280.id_ce_policyConstraints,
            True,
            certificate_extension.PolicyConstraintsCriticalityValidator(),
            None,
        ),
        (
            rfc5280.id_ce_inhibitAnyPolicy,
            False,
            certificate_extension.InhibitAnyPolicyCriticalityValidator(),
            certificate_extension.InhibitAnyPolicyCriticalityValidator.VALIDATION_INHIBIT_ANYPOLICY_NOT_CRITICAL,
        ),
        (
            rfc5280.id_ce_inhibitAnyPolicy,
            True,
            certificate_extension.InhibitAnyPolicyCriticalityValidator(),
            None,
        ),
        (
            rfc5280.id_ce_freshestCRL,
            True,
            certificate_extension.FreshestCrlCriticalityValidator(),
            certificate_extension.FreshestCrlCriticalityValidator.VALIDATION_FRESHEST_CRL_CRITICAL,
        ),
        (
            rfc5280.id_ce_freshestCRL,
            False,
            certificate_extension.FreshestCrlCriticalityValidator(),
            None,
        ),
    ],
)
def test_extension_criticality(ext_oid, critical, validator, expected_finding):
    ext = rfc5280.Extension()
    ext["extnID"] = ext_oid
    ext["critical"] = critical
    ext["extnValue"] = b""

    ext_node = document.PDUNode(None, "ext", ext, None)

    assert validator.match(ext_node)

    if expected_finding is not None:
        with pytest.raises(validation.ValidationFindingEncountered) as e:
            validator.validate(ext_node)

        assert e.value.finding == expected_finding
    else:
        validator.validate(ext_node)
