"""LDAPv3 messages (RFC 4511) on pyasn1.

Only what an LDAP server needs: requests are decoded, responses encoded.

pyasn1 can't decode a recursive type, and LDAP's Filter is one (an AND holds
Filters). So Filter is built in levels: level 0 has no and/or/not, and each
level's and/or/not hold the level below. MAX_FILTER_DEPTH levels are far more
than any real client uses; a deeper filter fails to decode, and the server
answers protocolError.
"""
from pyasn1.codec.ber import decoder, encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import namedtype, tag, univ

MAX_FILTER_DEPTH = 16
MAX_MESSAGE = 1 << 20  # bytes; LDAP requests to this server are small

# Result codes (RFC 4511, appendix A).
SUCCESS = 0
OPERATIONS_ERROR = 1
PROTOCOL_ERROR = 2
SIZE_LIMIT_EXCEEDED = 4
COMPARE_FALSE = 5
COMPARE_TRUE = 6
AUTH_METHOD_NOT_SUPPORTED = 7
UNAVAILABLE_CRITICAL_EXTENSION = 12
NO_SUCH_ATTRIBUTE = 16
NO_SUCH_OBJECT = 32
INVALID_DN_SYNTAX = 34
INVALID_CREDENTIALS = 49
INSUFFICIENT_ACCESS_RIGHTS = 50
UNWILLING_TO_PERFORM = 53
OTHER = 80

PAGED_RESULTS_OID = "1.2.840.113556.1.4.319"  # RFC 2696
NOTICE_OF_DISCONNECTION_OID = "1.3.6.1.4.1.1466.20036"
WHOAMI_OID = "1.3.6.1.4.1.4203.1.11.3"  # RFC 4532 "Who am I?"


def _app(n, constructed=True):
    return tag.Tag(tag.tagClassApplication, tag.tagFormatConstructed if constructed else tag.tagFormatSimple, n)


def _ctx(n, constructed=False):
    return tag.Tag(tag.tagClassContext, tag.tagFormatConstructed if constructed else tag.tagFormatSimple, n)


def _seq(*fields):
    return namedtype.NamedTypes(*fields)


F = namedtype.NamedType
Opt = namedtype.OptionalNamedType
Dflt = namedtype.DefaultedNamedType
OctetString = univ.OctetString


# ---- shared pieces ------------------------------------------------------------
class AttributeValueAssertion(univ.Sequence):
    componentType = _seq(F("attributeDesc", OctetString()), F("assertionValue", OctetString()))


class PartialAttribute(univ.Sequence):
    componentType = _seq(F("type", OctetString()), F("vals", univ.SetOf(componentType=OctetString())))


class PartialAttributeList(univ.SequenceOf):
    componentType = PartialAttribute()


class Control(univ.Sequence):
    componentType = _seq(F("controlType", OctetString()),
                         Dflt("criticality", univ.Boolean(False)),
                         Opt("controlValue", OctetString()))


class Controls(univ.SequenceOf):
    componentType = Control()


def _result_fields():
    return [F("resultCode", univ.Enumerated()), F("matchedDN", OctetString()),
            F("diagnosticMessage", OctetString()),
            Opt("referral", univ.SequenceOf(componentType=OctetString()).subtype(implicitTag=_ctx(3, True)))]


# ---- Filter -------------------------------------------------------------------
class SubstringFilter(univ.Sequence):
    componentType = _seq(
        F("type", OctetString()),
        F("substrings", univ.SequenceOf(componentType=univ.Choice(componentType=_seq(
            F("initial", OctetString().subtype(implicitTag=_ctx(0))),
            F("any", OctetString().subtype(implicitTag=_ctx(1))),
            F("final", OctetString().subtype(implicitTag=_ctx(2))))))))


class MatchingRuleAssertion(univ.Sequence):
    componentType = _seq(Opt("matchingRule", OctetString().subtype(implicitTag=_ctx(1))),
                         Opt("type", OctetString().subtype(implicitTag=_ctx(2))),
                         F("matchValue", OctetString().subtype(implicitTag=_ctx(3))),
                         Dflt("dnAttributes", univ.Boolean(False).subtype(implicitTag=_ctx(4))))


def _leaf_filters():
    return [F("equalityMatch", AttributeValueAssertion().subtype(implicitTag=_ctx(3, True))),
            F("substrings", SubstringFilter().subtype(implicitTag=_ctx(4, True))),
            F("greaterOrEqual", AttributeValueAssertion().subtype(implicitTag=_ctx(5, True))),
            F("lessOrEqual", AttributeValueAssertion().subtype(implicitTag=_ctx(6, True))),
            F("present", OctetString().subtype(implicitTag=_ctx(7))),
            F("approxMatch", AttributeValueAssertion().subtype(implicitTag=_ctx(8, True))),
            F("extensibleMatch", MatchingRuleAssertion().subtype(implicitTag=_ctx(9, True)))]


def _short_repr(self):
    # pyasn1 formats repr() of a whole type in some messages it prepares in
    # advance; a level's full repr holds the level below three times over.
    return f"<{type(self).__name__}>"


def _make_filter(depth):
    level = type("Filter0", (univ.Choice,), {"componentType": _seq(*_leaf_filters()),
                                             "__repr__": _short_repr})
    for d in range(1, depth + 1):
        below = level
        level = type(f"Filter{d}", (univ.Choice,), {"__repr__": _short_repr, "componentType": _seq(
            F("and", univ.SetOf(componentType=below()).subtype(implicitTag=_ctx(0, True))),
            F("or", univ.SetOf(componentType=below()).subtype(implicitTag=_ctx(1, True))),
            # [2] Filter: a CHOICE can't be tagged implicitly, so this tag is explicit.
            F("not", below().subtype(explicitTag=_ctx(2, True))),
            *_leaf_filters())})
    return level


Filter = _make_filter(MAX_FILTER_DEPTH)


# ---- requests -----------------------------------------------------------------
class BindRequest(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(_app(0))
    componentType = _seq(
        F("version", univ.Integer()), F("name", OctetString()),
        F("authentication", univ.Choice(componentType=_seq(
            F("simple", OctetString().subtype(implicitTag=_ctx(0))),
            F("sasl", univ.Sequence(componentType=_seq(
                F("mechanism", OctetString()), Opt("credentials", OctetString()))).subtype(
                implicitTag=_ctx(3, True)))))))


class UnbindRequest(univ.Null):
    tagSet = univ.Null.tagSet.tagImplicitly(_app(2, False))


class SearchRequest(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(_app(3))
    componentType = _seq(
        F("baseObject", OctetString()), F("scope", univ.Enumerated()),
        F("derefAliases", univ.Enumerated()), F("sizeLimit", univ.Integer()),
        F("timeLimit", univ.Integer()), F("typesOnly", univ.Boolean()), F("filter", Filter()),
        F("attributes", univ.SequenceOf(componentType=OctetString())))


class ModifyRequest(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(_app(6))
    componentType = _seq(
        F("object", OctetString()),
        F("changes", univ.SequenceOf(componentType=univ.Sequence(componentType=_seq(
            F("operation", univ.Enumerated()), F("modification", PartialAttribute()))))))


class AddRequest(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(_app(8))
    componentType = _seq(F("entry", OctetString()), F("attributes", PartialAttributeList()))


class DelRequest(univ.OctetString):
    tagSet = univ.OctetString.tagSet.tagImplicitly(_app(10, False))


class ModifyDNRequest(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(_app(12))
    componentType = _seq(F("entry", OctetString()), F("newrdn", OctetString()),
                         F("deleteoldrdn", univ.Boolean()),
                         Opt("newSuperior", OctetString().subtype(implicitTag=_ctx(0))))


class CompareRequest(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(_app(14))
    componentType = _seq(F("entry", OctetString()), F("ava", AttributeValueAssertion()))


class AbandonRequest(univ.Integer):
    tagSet = univ.Integer.tagSet.tagImplicitly(_app(16, False))


class ExtendedRequest(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(_app(23))
    componentType = _seq(F("requestName", OctetString().subtype(implicitTag=_ctx(0))),
                         Opt("requestValue", OctetString().subtype(implicitTag=_ctx(1))))


class RequestMessage(univ.Sequence):
    componentType = _seq(
        F("messageID", univ.Integer()),
        F("protocolOp", univ.Choice(componentType=_seq(
            F("bindRequest", BindRequest()), F("unbindRequest", UnbindRequest()),
            F("searchRequest", SearchRequest()), F("modifyRequest", ModifyRequest()),
            F("addRequest", AddRequest()), F("delRequest", DelRequest()),
            F("modDNRequest", ModifyDNRequest()), F("compareRequest", CompareRequest()),
            F("abandonRequest", AbandonRequest()), F("extendedReq", ExtendedRequest())))),
        Opt("controls", Controls().subtype(implicitTag=_ctx(0, True))))


# ---- responses ------------------------------------------------------------------
def _result_type(name, n, extra=()):
    return type(name, (univ.Sequence,), {"tagSet": univ.Sequence.tagSet.tagImplicitly(_app(n)),
                                         "componentType": _seq(*_result_fields(), *extra)})


BindResponse = _result_type("BindResponse", 1, [Opt("serverSaslCreds", OctetString().subtype(implicitTag=_ctx(7)))])
SearchResultDone = _result_type("SearchResultDone", 5)
ModifyResponse = _result_type("ModifyResponse", 7)
AddResponse = _result_type("AddResponse", 9)
DelResponse = _result_type("DelResponse", 11)
ModifyDNResponse = _result_type("ModifyDNResponse", 13)
CompareResponse = _result_type("CompareResponse", 15)
ExtendedResponse = _result_type("ExtendedResponse", 24, [
    Opt("responseName", OctetString().subtype(implicitTag=_ctx(10))),
    Opt("responseValue", OctetString().subtype(implicitTag=_ctx(11)))])


class SearchResultEntry(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(_app(4))
    componentType = _seq(F("objectName", OctetString()), F("attributes", PartialAttributeList()))


RESPONSES = {"bindResponse": BindResponse, "searchResEntry": SearchResultEntry,
             "searchResDone": SearchResultDone, "modifyResponse": ModifyResponse,
             "addResponse": AddResponse, "delResponse": DelResponse,
             "modDNResponse": ModifyDNResponse, "compareResponse": CompareResponse,
             "extendedResp": ExtendedResponse}

# The response for each request that gets one.
RESPONSE_FOR = {"bindRequest": "bindResponse", "searchRequest": "searchResDone",
                "modifyRequest": "modifyResponse", "addRequest": "addResponse",
                "delRequest": "delResponse", "modDNRequest": "modDNResponse",
                "compareRequest": "compareResponse", "extendedReq": "extendedResp"}


class ResponseMessage(univ.Sequence):
    componentType = _seq(
        F("messageID", univ.Integer()),
        F("protocolOp", univ.Choice(componentType=_seq(*(F(k, v()) for k, v in RESPONSES.items())))),
        Opt("controls", Controls().subtype(implicitTag=_ctx(0, True))))


class PagedResultsValue(univ.Sequence):
    componentType = _seq(F("size", univ.Integer()), F("cookie", OctetString()))


# ---- framing, decoding, encoding ------------------------------------------------
class FramingError(Exception):
    """The byte stream isn't LDAP; the connection must be closed."""


def message_length(head):
    """From the first bytes of a message, its total length, or None if more
    bytes are needed to tell. Raises FramingError for what LDAP never sends."""
    if not head:
        return None
    if head[0] != 0x30:
        raise FramingError("not an LDAPMessage")
    if len(head) < 2:
        return None
    first = head[1]
    if first < 0x80:
        return 2 + first
    n = first & 0x7F
    if n == 0 or n > 4:
        raise FramingError("indefinite or oversized length")
    if len(head) < 2 + n:
        return None
    length = int.from_bytes(head[2:2 + n], "big")
    if length > MAX_MESSAGE:
        raise FramingError(f"message of {length} bytes is too large")
    return 2 + n + length


def peek_message_id(data):
    """The messageID of a message that failed to decode, if it can be read."""
    try:
        seq, _ = decoder.decode(data)
        return int(seq[0])
    except (PyAsn1Error, IndexError, TypeError, ValueError):
        return None


def decode_request(data):
    """Decode one whole LDAPMessage. Raises PyAsn1Error if it isn't valid."""
    msg, rest = decoder.decode(data, asn1Spec=RequestMessage())
    if rest:
        raise PyAsn1Error("trailing bytes after the message")
    return msg


def text(value):
    """An OCTET STRING as text (LDAP strings are UTF-8)."""
    return bytes(value).decode("utf-8", "replace")


def _fill_result(op, code, matched="", message=""):
    op["resultCode"] = code
    op["matchedDN"] = matched
    op["diagnosticMessage"] = message


def encode(message_id, choice, fill, controls=()):
    """Encode a response: `fill(op)` sets the fields of the `choice` operation."""
    msg = ResponseMessage()
    msg["messageID"] = message_id
    op = RESPONSES[choice]()
    fill(op)
    msg["protocolOp"][choice] = op
    if controls:
        cs = msg["controls"]
        for i, (oid, value) in enumerate(controls):
            c = Control()
            c["controlType"] = oid
            c["controlValue"] = value
            cs[i] = c
    return encoder.encode(msg)


def encode_result(message_id, choice, code, matched="", message="", controls=()):
    return encode(message_id, choice, lambda op: _fill_result(op, code, matched, message), controls)


def encode_entry(message_id, dn, attributes):
    """A SearchResultEntry. `attributes` is a list of (name, [values])."""
    def fill(op):
        op["objectName"] = dn.encode()
        al = op["attributes"]
        for i, (name, values) in enumerate(attributes):
            pa = PartialAttribute()
            pa["type"] = name.encode()
            vs = pa["vals"]
            for j, v in enumerate(values):
                vs[j] = v.encode() if isinstance(v, str) else v
            al[i] = pa
    return encode(message_id, "searchResEntry", fill)


def encode_extended(message_id, value):
    """A successful ExtendedResponse carrying responseValue (no responseName)."""
    def fill(op):
        _fill_result(op, 0)
        op["responseValue"] = value.encode()
    return encode(message_id, "extendedResp", fill)


def encode_paged_value(cookie=b""):
    v = PagedResultsValue()
    v["size"] = 0
    v["cookie"] = cookie
    return encoder.encode(v)


def encode_disconnection(code, message):
    """Notice of Disconnection (RFC 4511 4.4.1): an unsolicited extendedResp."""
    def fill(op):
        _fill_result(op, code, "", message)
        op["responseName"] = NOTICE_OF_DISCONNECTION_OID
    return encode(0, "extendedResp", fill)
