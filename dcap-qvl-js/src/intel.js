// Intel SGX PCK extension parsing
// Converted from intel.rs

const utils = require('./utils');
const oids = require('./oids');
const asn1 = require('asn1.js');
const { PROCESSOR_ISSUER, PLATFORM_ISSUER, PROCESSOR_ISSUER_ID, PLATFORM_ISSUER_ID } = require('./constants');

class PckExtension {
    constructor(ppid, cpuSvn, pceSvn, pceId, fmspc, sgxType, platformInstanceId) {
        this.ppid = ppid;
        this.cpuSvn = cpuSvn;
        this.pceSvn = pceSvn;
        this.pceId = pceId;
        this.fmspc = fmspc;
        this.sgxType = sgxType;
        this.platformInstanceId = platformInstanceId;
    }
}

function findExtensionRequired(path, extension) {
    return utils.findExtension(path, extension);
}

function findExtensionOptional(path, extension) {
    try {
        return utils.findExtension(path, extension);
    } catch (e) {
        return null;
    }
}

function decodeEnumerated(bytes) {
    if (bytes.length === 1) {
        return bytes[0];
    } else if (bytes.length === 2) {
        return (bytes[0] << 8) | bytes[1];
    } else {
        throw new Error(`Unexpected ENUMERATED length: ${bytes.length}`);
    }
}

function parsePckExtension(certDer) {
    const extension = utils.getIntelExtension(certDer);

    const ppid = findExtensionRequired([oids.PPID], extension);
    const cpuSvn = utils.getCpuSvn(extension);
    const pceSvn = utils.getPceSvn(extension);
    const pceId = findExtensionRequired([oids.PCEID], extension);
    const fmspc = utils.getFmspc(extension);
    const sgxType = decodeEnumerated(findExtensionRequired([oids.SGX_TYPE], extension));
    const platformInstanceId = findExtensionOptional([oids.PLATFORM_INSTANCE_ID], extension);

    return new PckExtension(ppid, cpuSvn, pceSvn, pceId, fmspc, sgxType, platformInstanceId);
}

function extractCertChain(quote) {
    try {
        const chainBytes = quote.rawCertChain();
        const certs = utils.extractCerts(chainBytes);
        return certs;
    } catch (e) {
        const certData = quote.authData.version === 3
            ? quote.authData.data.certificationData
            : quote.authData.data.qeReportData.certificationData;

        if (certData.certType === 4) { // PCK_ID_PCK_CERTIFICATE
            return [certData.body];
        }

        throw new Error(`Certification data type ${certData.certType} is not supported (expecting 4 or 5)`);
    }
}

// Get CA type from quote (processor or platform)
function getCa(quote) {
    try {
        const rawCertChain = quote.rawCertChain();
        const certs = utils.extractCerts(rawCertChain);

        if (certs.length === 0) {
            throw new Error('Invalid certificate');
        }

        const cert = utils.Certificate.decode(certs[0], 'der');
        const issuerStr = formatDistinguishedName(cert.tbsCertificate.issuer);

        if (issuerStr.includes(PROCESSOR_ISSUER)) {
            return PROCESSOR_ISSUER_ID;
        } else if (issuerStr.includes(PLATFORM_ISSUER)) {
            return PLATFORM_ISSUER_ID;
        }

        return PROCESSOR_ISSUER_ID; // default
    } catch (e) {
        return PROCESSOR_ISSUER_ID; // default
    }
}

// OID to attribute name mapping for Distinguished Name
const DN_OID_MAP = {
    '2.5.4.3': 'CN',   // Common Name
    '2.5.4.6': 'C',    // Country
    '2.5.4.7': 'L',    // Locality
    '2.5.4.8': 'ST',   // State/Province
    '2.5.4.10': 'O',   // Organization
    '2.5.4.11': 'OU',  // Organizational Unit
};

// ASN.1 definitions for parsing Distinguished Name
const AttributeTypeAndValue = asn1.define('AttributeTypeAndValue', function () {
    this.seq().obj(
        this.key('type').objid(),
        this.key('value').any()
    );
});

const RelativeDistinguishedName = asn1.define('RelativeDistinguishedName', function () {
    this.setof(AttributeTypeAndValue);
});

const RDNSequence = asn1.define('RDNSequence', function () {
    this.seqof(RelativeDistinguishedName);
});

// Format X.509 Distinguished Name to string
function formatDistinguishedName(name) {
    try {
        // Encode the name object back to DER format
        const AnyWrapper = asn1.define('AnyWrapper', function () {
            this.any();
        });
        const derBuffer = AnyWrapper.encode(name, 'der');

        // Decode as RDNSequence
        const rdnSequence = RDNSequence.decode(derBuffer, 'der');

        const parts = [];
        for (const rdn of rdnSequence) {
            for (const atv of rdn) {
                const oidStr = atv.type.join('.');
                const attrName = DN_OID_MAP[oidStr] || oidStr;

                // Extract string value from the ANY field
                let value = '';
                if (Buffer.isBuffer(atv.value)) {
                    // If it's already a buffer, try to decode it
                    // The value is typically a PrintableString or UTF8String
                    // Skip the tag and length bytes to get the actual string
                    if (atv.value.length > 2) {
                        const tag = atv.value[0];
                        const len = atv.value[1];
                        if (len <= atv.value.length - 2) {
                            value = atv.value.slice(2, 2 + len).toString('utf-8');
                        } else {
                            value = atv.value.toString('utf-8');
                        }
                    } else {
                        value = atv.value.toString('utf-8');
                    }
                } else if (typeof atv.value === 'string') {
                    value = atv.value;
                } else if (atv.value && atv.value.toString) {
                    value = atv.value.toString('utf-8');
                }

                parts.push(`${attrName}=${value}`);
            }
        }

        return parts.join(', ');
    } catch (e) {
        // Fallback: try to extract readable strings from raw buffer
        try {
            const AnyWrapper = asn1.define('AnyWrapper', function () {
                this.any();
            });
            const derBuffer = AnyWrapper.encode(name, 'der');
            // Extract ASCII printable characters
            const str = derBuffer.toString('utf-8').replace(/[^\x20-\x7E]/g, ' ');
            return str;
        } catch (e2) {
            return '';
        }
    }
}

// Get FMSPC from quote
function getFmspc(quote) {
    const rawCertChain = quote.rawCertChain();
    const certs = utils.extractCerts(rawCertChain);

    if (certs.length === 0) {
        throw new Error('Invalid certificate');
    }

    const extensionSection = utils.getIntelExtension(certs[0]);
    return utils.getFmspc(extensionSection);
}

module.exports = {
    PckExtension,
    parsePckExtension,
    extractCertChain,
    getCa,
    getFmspc,
};
