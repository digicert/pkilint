import binascii
from typing import NamedTuple, Set, Optional

from cryptography import exceptions
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448
from pyasn1.codec.der.encoder import encode
from pyasn1.error import PyAsn1Error
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280, rfc8410, rfc3279, rfc5480
from pyasn1_fasder import decode_der

from pkilint import validation, util, document
from pkilint.ietf.asn1 import rfc10073
from pkilint.itu import bitstring
from pkilint.nist.asn1 import csor
from pkilint.pkix.certificate.certificate_extension import KeyUsageBitName
from pkilint.pkix.key import verify_signature


class SubjectPublicKeyDecoder(document.ValueDecoder):
    def __init__(self, *, type_mappings):
        super().__init__(
            type_path="algorithm.algorithm",
            value_path="subjectPublicKey",
            type_mappings=type_mappings,
        )

    def decode_value(self, node, type_node, value_node, pdu_type):
        if isinstance(pdu_type, univ.OctetString):
            # map the BIT STRING into an OCTET STRING
            try:
                pdu = pdu_type.clone(value=value_node.pdu.asOctets())
            except PyAsn1Error as e:
                # bubble up any constraint violations
                raise document.SubstrateDecodingFailedError(
                    value_node.document, pdu_type, value_node, str(e)
                )

            return document.create_and_append_node_from_pdu(
                value_node.document, pdu, value_node
            )
        else:
            return super().decode_value(node, type_node, value_node, pdu_type)


class SubjectPublicKeyDecodingValidator(validation.DecodingValidator):
    def __init__(self, *, decode_func, **kwargs):
        super().__init__(
            pdu_class=rfc5280.SubjectPublicKeyInfo, decode_func=decode_func, **kwargs
        )


class SubjectPublicKeyParametersDecoder(document.ValueDecoder):
    def __init__(self, *, type_mappings):
        super().__init__(
            type_path="algorithm.algorithm",
            value_path="algorithm.parameters",
            type_mappings=type_mappings,
        )


class SubjectPublicKeyParametersDecodingValidator(validation.DecodingValidator):
    def __init__(self, *, decode_func, **kwargs):
        super().__init__(
            pdu_class=rfc5280.SubjectPublicKeyInfo, decode_func=decode_func, **kwargs
        )


class SubjectKeyIdentifierValidator(validation.Validator):
    VALIDATION_UNKNOWN_METHOD = validation.ValidationFinding(
        validation.ValidationFindingSeverity.NOTICE,
        "pkix.unknown_subject_key_identifier_calculation_method",
    )

    # TODO: consider renaming the finding code after weighing risk of user breakage
    VALIDATION_METHOD_1 = validation.ValidationFinding(
        validation.ValidationFindingSeverity.INFO,
        "pkix.subject_key_identifier_method_1_identified",
    )

    # TODO: consider renaming the finding code after weighing risk of user breakage
    VALIDATION_METHOD_2 = validation.ValidationFinding(
        validation.ValidationFindingSeverity.INFO,
        "pkix.subject_key_identifier_method_2_identified",
    )

    VALIDATION_RFC7093_METHOD_1 = validation.ValidationFinding(
        validation.ValidationFindingSeverity.INFO,
        "pkix.subject_key_identifier_rfc7093_method_1_identified",
    )

    VALIDATION_RFC7093_METHOD_2 = validation.ValidationFinding(
        validation.ValidationFindingSeverity.INFO,
        "pkix.subject_key_identifier_rfc7093_method_2_identified",
    )

    VALIDATION_RFC7093_METHOD_3 = validation.ValidationFinding(
        validation.ValidationFindingSeverity.INFO,
        "pkix.subject_key_identifier_rfc7093_method_3_identified",
    )

    def __init__(self):
        super().__init__(
            validations=[
                self.VALIDATION_UNKNOWN_METHOD,
                self.VALIDATION_METHOD_1,
                self.VALIDATION_METHOD_2,
                self.VALIDATION_RFC7093_METHOD_1,
                self.VALIDATION_RFC7093_METHOD_2,
                self.VALIDATION_RFC7093_METHOD_3,
            ],
            pdu_class=rfc5280.SubjectKeyIdentifier,
        )

    @staticmethod
    def _calculate_rfc5280_method2_id(sha1_hash):
        last_8_octets = bytearray(sha1_hash[12:])
        last_8_octets[0] = 0x40 | (last_8_octets[0] & 0xF)

        return bytes(last_8_octets)

    _RFC7093_HASH_CLS_TO_FINDINGS = {
        hashes.SHA256: VALIDATION_RFC7093_METHOD_1,
        hashes.SHA384: VALIDATION_RFC7093_METHOD_2,
        hashes.SHA512: VALIDATION_RFC7093_METHOD_3,
    }

    # TODO: support RFC 7093 method 4
    @staticmethod
    def _calculate_rfc7093_method_hash(public_key_octets, hash_cls):
        h = util.calculate_hash(public_key_octets, hash_cls())

        # leftmost 160 bits (i.e., 20 octets)
        return h[:20]

    def validate(self, node):
        public_key_node = node.document.root.navigate(
            "tbsCertificate.subjectPublicKeyInfo.subjectPublicKey"
        )

        public_key_octets = public_key_node.pdu.asOctets()

        identifier_octets = bytes(node.pdu)

        public_key_sha1 = util.calculate_sha1_hash(public_key_octets)

        if identifier_octets == public_key_sha1:
            finding = self.VALIDATION_METHOD_1
        elif (
            identifier_octets
            == SubjectKeyIdentifierValidator._calculate_rfc5280_method2_id(
                public_key_sha1
            )
        ):
            finding = self.VALIDATION_METHOD_2
        else:
            finding = next(
                (
                    f
                    for h, f in SubjectKeyIdentifierValidator._RFC7093_HASH_CLS_TO_FINDINGS.items()
                    if SubjectKeyIdentifierValidator._calculate_rfc7093_method_hash(
                        public_key_octets, h
                    )
                    == identifier_octets
                ),
                self.VALIDATION_UNKNOWN_METHOD,
            )

        raise validation.ValidationFindingEncountered(finding)


class SubjectSignatureVerificationValidator(validation.Validator):
    VALIDATION_SIGNATURE_MISMATCH = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR, "pkix.signature_verification_failed"
    )

    VALIDATION_UNSUPPORTED_ALGORITHM = validation.ValidationFinding(
        validation.ValidationFindingSeverity.NOTICE,
        "pkix.unsupported_algorithm",
    )

    def __init__(self, *, tbs_node_retriever, **kwargs):
        super().__init__(
            validations=[
                self.VALIDATION_SIGNATURE_MISMATCH,
                self.VALIDATION_UNSUPPORTED_ALGORITHM,
            ],
            **kwargs,
        )

        self._tbs_node_retriever = tbs_node_retriever

    def validate(self, node):
        issuer_cert_doc = document.get_document_by_name(node, "issuer")

        public_key = issuer_cert_doc.public_key_object
        if public_key is None:
            raise validation.ValidationFindingEncountered(
                self.VALIDATION_UNSUPPORTED_ALGORITHM
            )

        subject_crypto_doc = node.document.cryptography_object

        tbs_octets = encode(self._tbs_node_retriever(node).pdu)

        try:
            if not verify_signature(
                public_key,
                tbs_octets,
                node.pdu.asOctets(),
                subject_crypto_doc.signature_hash_algorithm,
            ):
                raise validation.ValidationFindingEncountered(
                    self.VALIDATION_SIGNATURE_MISMATCH
                )
        except exceptions.UnsupportedAlgorithm:
            raise validation.ValidationFindingEncountered(
                self.VALIDATION_UNSUPPORTED_ALGORITHM
            )


class AllowedPublicKeyAlgorithmEncodingValidator(validation.Validator):
    def __init__(self, *, validation, allowed_encodings, **kwargs):
        super().__init__(validations=[validation], **kwargs)

        self._allowed_encodings = allowed_encodings

    def validate(self, node):
        encoded = encode(node.pdu)

        if encoded not in self._allowed_encodings:
            encoded_str = binascii.hexlify(encoded).decode("us-ascii")

            raise validation.ValidationFindingEncountered(
                self._validations[0], f"Prohibited encoding: {encoded_str}"
            )


class SpkiKeyUsageConsistencyValidator(validation.Validator):
    class KeyUsageBitsAndValidationFindingPair(NamedTuple):
        key_usage_bits: Set[str]
        validation_finding: validation.ValidationFinding

    class AlgorithmKeyUsageRequirement(NamedTuple):
        allowed: "SpkiKeyUsageConsistencyValidator.KeyUsageBitsAndValidationFindingPair"
        required: Optional[
            "SpkiKeyUsageConsistencyValidator.KeyUsageBitsAndValidationFindingPair"
        ]

    VALIDATION_RSA_PROHIBITED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_prohibited_for_rsa",
    )

    VALIDATION_EC_PROHIBITED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_prohibited_for_ec",
    )

    VALIDATION_EDWARDS_MISSING_REQUIRED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_required_but_missing_for_edwards_curve",
    )

    VALIDATION_EDWARDS_PROHIBITED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_prohibited_for_edwards_curve",
    )

    VALIDATION_MLDSA_PROHIBITED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_prohibited_for_mldsa",
    )

    VALIDATION_HASH_MLDSA_PROHIBITED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_prohibited_for_hash_mldsa",
    )

    VALIDATION_SLHDSA_PROHIBITED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_prohibited_for_slhdsa",
    )

    VALIDATION_HASH_SLHDSA_PROHIBITED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_prohibited_for_hash_slhdsa",
    )

    VALIDATION_MLKEM_PROHIBITED_KEY_USAGE_VALUE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.key_usage_value_prohibited_for_mlkem",
    )

    VALIDATION_COMPOSITE_MLDSA_PROHIBITED_KEY_USAGE_VALUE = (
        validation.ValidationFinding(
            validation.ValidationFindingSeverity.ERROR,
            "pkix.key_usage_value_prohibited_for_composite_mldsa",
        )
    )

    VALIDATION_UNSUPPORTED_PUBLIC_KEY_ALGORITHM = validation.ValidationFinding(
        validation.ValidationFindingSeverity.NOTICE,
        "pkix.public_key_algorithm_unsupported",
    )

    _RSA = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # all bits are allowed except for keyAgreement, see RFC 4055 section 1.2
            key_usage_bits=KeyUsageBitName.all_bits() - {KeyUsageBitName.KEY_AGREEMENT},
            validation_finding=VALIDATION_RSA_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _EC = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # all bits are allowed except for keyEncipherment and dataEncipherment, see RFC 8813 section 3
            key_usage_bits=KeyUsageBitName.all_bits()
            - {KeyUsageBitName.KEY_ENCIPHERMENT, KeyUsageBitName.DATA_ENCIPHERMENT},
            validation_finding=VALIDATION_EC_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _EDWARDS_KEY_AGREEMENT = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # see RFC 9295, section 3
            key_usage_bits={
                KeyUsageBitName.KEY_AGREEMENT,
                KeyUsageBitName.DECIPHER_ONLY,
                KeyUsageBitName.ENCIPHER_ONLY,
            },
            validation_finding=VALIDATION_EDWARDS_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=KeyUsageBitsAndValidationFindingPair(
            # see RFC 9295, section 3
            key_usage_bits={
                KeyUsageBitName.KEY_AGREEMENT,
            },
            validation_finding=VALIDATION_EDWARDS_MISSING_REQUIRED_KEY_USAGE_VALUE,
        ),
    )

    _DIGITAL_SIGNATURE_ALGORITHM_BITS = {
        KeyUsageBitName.DIGITAL_SIGNATURE,
        KeyUsageBitName.NON_REPUDIATION,
        KeyUsageBitName.KEY_CERT_SIGN,
        KeyUsageBitName.CRL_SIGN,
    }

    _EDWARDS_DIGITAL_SIGNATURE = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # see RFC 9295, section 3
            key_usage_bits=_DIGITAL_SIGNATURE_ALGORITHM_BITS,
            validation_finding=VALIDATION_EDWARDS_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _MLDSA = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # see
            # https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-05.html#name-key-usage-bits
            key_usage_bits=_DIGITAL_SIGNATURE_ALGORITHM_BITS,
            validation_finding=VALIDATION_MLDSA_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _HASH_MLDSA = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # see
            # https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-05.html#name-key-usage-bits
            key_usage_bits={
                KeyUsageBitName.DIGITAL_SIGNATURE,
                KeyUsageBitName.NON_REPUDIATION,
            },
            validation_finding=VALIDATION_HASH_MLDSA_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _SLHDSA = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # see https://www.ietf.org/archive/id/draft-ietf-lamps-x509-slhdsa-03.html#name-key-usage-bits
            key_usage_bits=_DIGITAL_SIGNATURE_ALGORITHM_BITS,
            validation_finding=VALIDATION_SLHDSA_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _HASH_SLHDSA = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # see https://www.ietf.org/archive/id/draft-ietf-lamps-x509-slhdsa-03.html#name-key-usage-bits
            key_usage_bits={
                KeyUsageBitName.DIGITAL_SIGNATURE,
                KeyUsageBitName.NON_REPUDIATION,
            },
            validation_finding=VALIDATION_HASH_SLHDSA_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _MLKEM = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # see https://datatracker.ietf.org/doc/html/draft-ietf-lamps-kyber-certificates-07#section-3
            key_usage_bits={KeyUsageBitName.KEY_ENCIPHERMENT},
            validation_finding=VALIDATION_MLKEM_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _COMPOSITE_MLDSA = AlgorithmKeyUsageRequirement(
        allowed=KeyUsageBitsAndValidationFindingPair(
            # see RFC 10073, section 5.2
            key_usage_bits=_DIGITAL_SIGNATURE_ALGORITHM_BITS,
            validation_finding=VALIDATION_COMPOSITE_MLDSA_PROHIBITED_KEY_USAGE_VALUE,
        ),
        required=None,
    )

    _KEY_USAGE_VALUE_ALLOWANCES = {}

    def __init__(self):
        validations = {self.VALIDATION_UNSUPPORTED_PUBLIC_KEY_ALGORITHM}

        for alg_allowance in self._KEY_USAGE_VALUE_ALLOWANCES.values():
            validations.add(alg_allowance.allowed.validation_finding)

            if alg_allowance.required:
                validations.add(alg_allowance.required.validation_finding)

        self._KEY_USAGE_VALUE_ALLOWANCES.update(
            {
                rfc3279.rsaEncryption: self._RSA,
                rfc5480.id_ecPublicKey: self._EC,
                **{
                    k: self._EDWARDS_KEY_AGREEMENT
                    for k in (
                        rfc8410.id_X448,
                        rfc8410.id_X25519,
                    )
                },
                **{
                    k: self._EDWARDS_DIGITAL_SIGNATURE
                    for k in (
                        rfc8410.id_Ed448,
                        rfc8410.id_Ed25519,
                    )
                },
                **{k: self._MLDSA for k in csor.MLDSA_OIDS},
                **{k: self._HASH_MLDSA for k in csor.HASH_MLDSA_OIDS},
                **{k: self._SLHDSA for k in csor.SLHDSA_OIDS},
                **{k: self._HASH_SLHDSA for k in csor.HASH_SLHDSA_OIDS},
                **{k: self._MLKEM for k in csor.MLKEM_OIDS},
                **{k: self._COMPOSITE_MLDSA for k in rfc10073.COMPOSITE_MLDSA_OIDS},
            }
        )

        super().__init__(
            validations=list(validations),
            pdu_class=rfc5280.KeyUsage,
        )

    def validate(self, node):
        spki_alg_oid = node.navigate(
            ":certificate.tbsCertificate.subjectPublicKeyInfo.algorithm.algorithm"
        ).pdu

        alg_allowances = self._KEY_USAGE_VALUE_ALLOWANCES.get(spki_alg_oid)

        if alg_allowances is None:
            raise validation.ValidationFindingEncountered(
                self.VALIDATION_UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
                f"Unsupported public key algorithm: {str(spki_alg_oid)}",
            )

        allowed_values_and_finding, required_values_and_finding = alg_allowances
        allowed_values, prohibited_finding = allowed_values_and_finding

        bit_set = bitstring.get_asserted_bit_set(node)

        prohibited_bits = bit_set - allowed_values

        if any(prohibited_bits):
            prohibited_ku_names = ", ".join(sorted(prohibited_bits))

            raise validation.ValidationFindingEncountered(
                prohibited_finding,
                f"Prohibited key usage value(s) present: {prohibited_ku_names}",
            )

        if required_values_and_finding is not None:
            required_values, missing_finding = required_values_and_finding

            missing_kus = required_values - bit_set

            if any(missing_kus):
                missing_ku_names = ", ".join(sorted(missing_kus))

                raise validation.ValidationFindingEncountered(
                    missing_finding,
                    f"Required key usage value(s) missing: {missing_ku_names}",
                )


class CaPrehashPublicKeyValidator(validation.Validator):
    VALIDATION_HASH_MLDSA_PROHIBITED_IN_CA_CERTIFICATE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR, "pkix.hash_mldsa_ca_key_prohibited"
    )

    VALIDATION_HASH_SLHDSA_PROHIBITED_IN_CA_CERTIFICATE = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR, "pkix.hash_slhdsa_ca_key_prohibited"
    )

    _PROHIBITED_ALG_OID_TO_FINDING_MAPPINGS = {}

    def __init__(self):
        self._PROHIBITED_ALG_OID_TO_FINDING_MAPPINGS.update(
            {
                **{
                    k: self.VALIDATION_HASH_MLDSA_PROHIBITED_IN_CA_CERTIFICATE
                    for k in csor.HASH_MLDSA_OIDS
                },
                **{
                    k: self.VALIDATION_HASH_SLHDSA_PROHIBITED_IN_CA_CERTIFICATE
                    for k in csor.HASH_SLHDSA_OIDS
                },
            }
        )

        super().__init__(
            validations=[
                self.VALIDATION_HASH_MLDSA_PROHIBITED_IN_CA_CERTIFICATE,
                self.VALIDATION_HASH_SLHDSA_PROHIBITED_IN_CA_CERTIFICATE,
            ],
            pdu_class=rfc5280.SubjectPublicKeyInfo,
            predicate=lambda n: n.document.is_ca,
        )

    def validate(self, node):
        spki_alg_oid = node.navigate("algorithm.algorithm").pdu

        finding = self._PROHIBITED_ALG_OID_TO_FINDING_MAPPINGS.get(spki_alg_oid)

        if finding:
            raise validation.ValidationFindingEncountered(
                finding,
                f"Prohibited public key algorithm in CA certificate: {str(spki_alg_oid)}",
            )


class CompositeMlDsaPublicKeyValidator(validation.Validator):
    """Validates the two components of a composite ML-DSA public key (RFC 10073, section 4):
    the ML-DSA public key of the named parameter set, followed by the traditional public
    key in the encoding the section requires.
    """

    VALIDATION_COMPOSITE_MLDSA_PUBLIC_KEY_INVALID = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.composite_mldsa_public_key_invalid",
    )

    _EC_CURVES = {
        "P-256": (ec.SECP256R1(), 65),
        "P-384": (ec.SECP384R1(), 97),
        "P-521": (ec.SECP521R1(), 133),
        "brainpoolP256r1": (ec.BrainpoolP256R1(), 65),
        "brainpoolP384r1": (ec.BrainpoolP384R1(), 97),
    }

    def __init__(self):
        super().__init__(
            validations=[self.VALIDATION_COMPOSITE_MLDSA_PUBLIC_KEY_INVALID],
            pdu_class=rfc5280.SubjectPublicKeyInfo,
            predicate=lambda n: n.navigate("algorithm.algorithm").pdu
            in rfc10073.COMPOSITE_MLDSA_OIDS,
        )

    def _traditional_key_problem(self, alg, key: bytes) -> Optional[str]:
        if alg.traditional is rfc10073.TraditionalAlgorithm.RSA:
            try:
                rsa_public_key, rest = decode_der(key, asn1Spec=rfc3279.RSAPublicKey())
            except (ValueError, PyAsn1Error) as e:
                return (
                    f"the traditional component is not a DER-encoded RSAPublicKey: {e}"
                )

            if rest:
                return f"{len(rest)} octet(s) follow the RSAPublicKey"

            modulus = int(rsa_public_key["modulus"])
            exponent = int(rsa_public_key["publicExponent"])

            # A DER INTEGER may be negative, and the bit length of a negative
            # modulus is that of its magnitude, so check the sign first.
            if modulus <= 0:
                return "the RSA modulus is not a positive integer"

            modulus_bits = modulus.bit_length()

            if modulus_bits != alg.traditional_parameter:
                return (
                    f"the RSA modulus is {modulus_bits} bits, but the algorithm requires "
                    f"{alg.traditional_parameter}"
                )

            # RFC 8017, section 3.1: e is between 3 and n - 1, and coprime to
            # lambda(n), which is even, so e is odd.
            if not 3 <= exponent < modulus or exponent % 2 == 0:
                return (
                    f"the RSA public exponent {exponent} is not an odd integer between 3 and "
                    f"n - 1 (RFC 8017, section 3.1)"
                )
        elif alg.traditional is rfc10073.TraditionalAlgorithm.ECDSA:
            curve, point_size = self._EC_CURVES[alg.traditional_parameter]

            if len(key) != point_size or key[0] != 0x04:
                return (
                    f"the traditional component is not an uncompressed {alg.traditional_parameter} "
                    f"point of {point_size} octets"
                )

            try:
                ec.EllipticCurvePublicKey.from_encoded_point(curve, key)
            except ValueError:
                return f"the traditional component is not a point on {alg.traditional_parameter}"
        else:
            key_class, key_size = (
                (ed25519.Ed25519PublicKey, 32)
                if alg.traditional is rfc10073.TraditionalAlgorithm.ED25519
                else (ed448.Ed448PublicKey, 57)
            )

            if len(key) != key_size:
                return f"the traditional component is {len(key)} octets, but must be {key_size}"

            try:
                key_class.from_public_bytes(key)
            except ValueError as e:
                return f"the traditional component is not a valid public key: {e}"

        return None

    def validate(self, node):
        alg = rfc10073.COMPOSITE_ALGORITHMS[node.navigate("algorithm.algorithm").pdu]
        key = node.navigate("subjectPublicKey").pdu.asOctets()

        if len(key) <= alg.mldsa_public_key_size:
            problem = (
                f"the key is {len(key)} octets, which leaves no traditional component after "
                f"the {alg.mldsa_public_key_size}-octet ML-DSA public key"
            )
        else:
            problem = self._traditional_key_problem(
                alg, key[alg.mldsa_public_key_size :]
            )

        if problem:
            raise validation.ValidationFindingEncountered(
                self.VALIDATION_COMPOSITE_MLDSA_PUBLIC_KEY_INVALID,
                f"{alg.name}: {problem}",
            )


class CompositeMlDsaSignatureValidator(validation.Validator):
    """Validates the two components of a composite ML-DSA signature value (RFC 10073,
    section 4): the ML-DSA signature of the named parameter set, followed by the
    traditional signature in the encoding the section requires. For ECDSA, r and s
    must also be in the range a valid signature has. The signature is not verified.
    """

    VALIDATION_COMPOSITE_MLDSA_SIGNATURE_INVALID = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.composite_mldsa_signature_invalid",
    )

    # The order n of the base point of each curve RFC 10073 uses with ECDSA
    # (SP 800-186, section 3.2.1; RFC 5639, section 3)
    _EC_ORDERS = {
        "P-256": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "P-384": int(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
            "581A0DB248B0A77AECEC196ACCC52973",
            16,
        ),
        "P-521": int(
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
            "FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
            16,
        ),
        "brainpoolP256r1": 0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
        "brainpoolP384r1": int(
            "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7"
            "CF3AB6AF6B7FC3103B883202E9046565",
            16,
        ),
    }

    # RFC 8032, section 3: an EdDSA signature has 2 * b bits
    _EDDSA_SIGNATURE_SIZES = {
        rfc10073.TraditionalAlgorithm.ED25519: 64,
        rfc10073.TraditionalAlgorithm.ED448: 114,
    }

    def __init__(self):
        super().__init__(
            validations=[self.VALIDATION_COMPOSITE_MLDSA_SIGNATURE_INVALID],
            path="certificate.signature",
            predicate=lambda n: n.navigate("^.signatureAlgorithm.algorithm").pdu
            in rfc10073.COMPOSITE_MLDSA_OIDS,
        )

    def _traditional_signature_problem(self, alg, signature: bytes) -> Optional[str]:
        if alg.traditional is rfc10073.TraditionalAlgorithm.ECDSA:
            try:
                ecdsa_sig_value, rest = decode_der(
                    signature, asn1Spec=rfc3279.ECDSA_Sig_Value()
                )
            except (ValueError, PyAsn1Error) as e:
                return f"the traditional signature is not a DER-encoded Ecdsa-Sig-Value: {e}"

            if rest:
                return f"{len(rest)} octet(s) follow the Ecdsa-Sig-Value"

            # FIPS 186-5, section 6.4.2: r and s are integers in [1, n - 1]. A DER
            # INTEGER may be zero, negative or larger than the order.
            order = self._EC_ORDERS[alg.traditional_parameter]

            for name in ("r", "s"):
                if not 1 <= int(ecdsa_sig_value[name]) < order:
                    return (
                        f"the ECDSA signature's {name} is not an integer between 1 and "
                        f"n - 1 for {alg.traditional_parameter} (FIPS 186-5, section 6.4.2)"
                    )

            return None

        if alg.traditional is rfc10073.TraditionalAlgorithm.RSA:
            # RFC 8017, sections 8.1.1 and 8.2.1: an octet string whose length is the
            # length in octets of the modulus
            signature_size = alg.traditional_parameter // 8
        else:
            signature_size = self._EDDSA_SIGNATURE_SIZES[alg.traditional]

        if len(signature) != signature_size:
            return (
                f"the traditional signature is {len(signature)} octets, but must be "
                f"{signature_size}"
            )

        return None

    def validate(self, node):
        alg = rfc10073.COMPOSITE_ALGORITHMS[
            node.navigate("^.signatureAlgorithm.algorithm").pdu
        ]
        signature = node.pdu.asOctets()

        if len(signature) <= alg.mldsa_signature_size:
            problem = (
                f"the signature is {len(signature)} octets, which leaves no traditional "
                f"signature after the {alg.mldsa_signature_size}-octet ML-DSA signature"
            )
        else:
            problem = self._traditional_signature_problem(
                alg, signature[alg.mldsa_signature_size :]
            )

        if problem:
            raise validation.ValidationFindingEncountered(
                self.VALIDATION_COMPOSITE_MLDSA_SIGNATURE_INVALID,
                f"{alg.name}: {problem}",
            )


class ObsoletePublicKeyAlgorithmValidator(validation.Validator):
    VALIDATION_IPD_ALGORITHM_PRESENT = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.public_key_nist_ipd_algorithm_present",
    )

    VALIDATION_ROUND3_ALGORITHM_PRESENT = validation.ValidationFinding(
        validation.ValidationFindingSeverity.ERROR,
        "pkix.public_key_nist_round3_algorithm_present",
    )

    _IPD_ALG_OIDS = {
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.12.4.4"),  # ML-DSA-44-ipd
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.12.6.5"),  # ML-DSA-65-ipd
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.12.8.7"),  # ML-DSA-87-ipd
        univ.ObjectIdentifier("1.3.9999.6.4.16"),  # SLH-DSA-SHA2-128s-ipd
        univ.ObjectIdentifier("1.3.9999.6.7.16"),  # SLH-DSA-SHAKE-128s-ipd
        univ.ObjectIdentifier("1.3.9999.6.4.13"),  # SLH-DSA-SHA2-128f-ipd
        univ.ObjectIdentifier("1.3.9999.6.7.13"),  # SLH-DSA-SHAKE-128f-ipd
        univ.ObjectIdentifier("1.3.9999.6.5.12"),  # SLH-DSA-SHA2-192s-ipd
        univ.ObjectIdentifier("1.3.9999.6.8.12"),  # SLH-DSA-SHAKE-192s-ipd
        univ.ObjectIdentifier("1.3.9999.6.5.10"),  # SLH-DSA-SHA2-192f-ipd
        univ.ObjectIdentifier("1.3.9999.6.8.10"),  # SLH-DSA-SHAKE-192f-ipd
        univ.ObjectIdentifier("1.3.9999.6.6.12"),  # SLH-DSA-SHA2-256s-ipd
        univ.ObjectIdentifier("1.3.9999.6.9.12"),  # SLH-DSA-SHAKE-256s-ipd
        univ.ObjectIdentifier("1.3.9999.6.6.10"),  # SLH-DSA-SHA2-256f-ipd
        univ.ObjectIdentifier("1.3.9999.6.9.10"),  # SLH-DSA-SHAKE-256f-ipd
        univ.ObjectIdentifier("1.3.6.1.4.1.22554.5.6.1"),  # ML-KEM-512-ipd
        univ.ObjectIdentifier("1.3.6.1.4.1.22554.5.6.2"),  # ML-KEM-768-ipd
        univ.ObjectIdentifier("1.3.6.1.4.1.22554.5.6.3"),  # ML-KEM-1024-ipd
    }

    _ROUND3_ALG_OIDS = {
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.7.4.4"),  # Dilithium2
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.7.6.5"),  # Dilithium3
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.7.8.7"),  # Dilithium5
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.11.4.4"),  # DilithiumAES2
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.11.6.5"),  # DilithiumAES3
        univ.ObjectIdentifier("1.3.6.1.4.1.2.267.11.8.7"),  # DilithiumAES5
        univ.ObjectIdentifier("1.3.9999.3.1"),  # Falcon-512
        univ.ObjectIdentifier("1.3.9999.3.4"),  # Falcon-1024
        univ.ObjectIdentifier("1.3.9999.6.4.1"),  # SPHINCS+-SHA256-128f-robust
        univ.ObjectIdentifier("1.3.9999.6.4.4"),  # SPHINCS+-SHA256-128f-simple
        univ.ObjectIdentifier("1.3.9999.6.4.7"),  # SPHINCS+-SHA256-128s-robust
        univ.ObjectIdentifier("1.3.9999.6.4.10"),  # SPHINCS+-SHA256-128s-simple
        univ.ObjectIdentifier("1.3.9999.6.5.1"),  # SPHINCS+-SHA256-192f-robust
        univ.ObjectIdentifier("1.3.9999.6.5.3"),  # SPHINCS+-SHA256-192f-simple
        univ.ObjectIdentifier("1.3.9999.6.5.5"),  # SPHINCS+-SHA256-192s-robust
        univ.ObjectIdentifier("1.3.9999.6.5.7"),  # SPHINCS+-SHA256-192s-simple
        univ.ObjectIdentifier("1.3.9999.6.6.1"),  # SPHINCS+-SHA256-256f-robust
        univ.ObjectIdentifier("1.3.9999.6.6.3"),  # SPHINCS+-SHA256-256f-simple
        univ.ObjectIdentifier("1.3.9999.6.6.5"),  # SPHINCS+-SHA256-256s-robust
        univ.ObjectIdentifier("1.3.9999.6.6.7"),  # SPHINCS+-SHA256-256s-simple
        univ.ObjectIdentifier("1.3.6.1.4.1.22554.5.6.4"),  # kyber512_aes
        univ.ObjectIdentifier("1.3.6.1.4.1.22554.5.6.5"),  # kyber768_aes
        univ.ObjectIdentifier("1.3.6.1.4.1.22554.5.6.6"),  # kyber1024_aes
    }

    def __init__(self):
        super().__init__(
            validations=[
                self.VALIDATION_IPD_ALGORITHM_PRESENT,
                self.VALIDATION_ROUND3_ALGORITHM_PRESENT,
            ],
            pdu_class=rfc5280.SubjectPublicKeyInfo,
        )

    def validate(self, node):
        spki_alg_oid = node.navigate("algorithm.algorithm").pdu

        if spki_alg_oid in self._IPD_ALG_OIDS:
            raise validation.ValidationFindingEncountered(
                self.VALIDATION_IPD_ALGORITHM_PRESENT,
                f"Obsolete NIST IPD public key algorithm: {str(spki_alg_oid)}",
            )

        if spki_alg_oid in self._ROUND3_ALG_OIDS:
            raise validation.ValidationFindingEncountered(
                self.VALIDATION_ROUND3_ALGORITHM_PRESENT,
                f"Obsolete NIST Round 3 public key algorithm: {str(spki_alg_oid)}",
            )
