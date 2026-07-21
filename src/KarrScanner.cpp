#include "KarrScanner.h"

bool karrPrefixMatches(const String &value, const String &prefix) {
    if (prefix.length() == 0 || value.length() < prefix.length()) {
        return false;
    }
    String left = value.substring(0, prefix.length());
    left.toUpperCase();
    String wanted = prefix;
    wanted.toUpperCase();
    return left == wanted;
}

static bool fingerprintMatches(const BleScanDevice &device, const KarrFingerprint &fingerprint) {
    // A fingerprint is intentionally tolerant: advertising fields may be omitted
    // or rotate, so one saved field match is enough to flag a diagnostic lead.
    bool selected = false;
    bool matched = false;
    if (fingerprint.namePrefix.length()) {
        selected = true;
        matched = matched || karrPrefixMatches(device.name, fingerprint.namePrefix);
    }
    if (fingerprint.addressPrefix.length()) {
        selected = true;
        matched = matched || karrPrefixMatches(device.address, fingerprint.addressPrefix);
    }
    if (fingerprint.addressType != 0xff) {
        selected = true;
        matched = matched || device.addressType == fingerprint.addressType;
    }
    if (fingerprint.serviceUuid.length()) {
        selected = true;
        matched = matched || device.serviceUuids.indexOf(fingerprint.serviceUuid) >= 0;
    }
    if (fingerprint.manufacturerPrefix.length()) {
        selected = true;
        matched = matched || karrPrefixMatches(device.manufacturerData, fingerprint.manufacturerPrefix);
    }
    if (fingerprint.serviceDataPrefix.length()) {
        selected = true;
        matched = matched || karrPrefixMatches(device.serviceData, fingerprint.serviceDataPrefix);
    }
    if (fingerprint.rawPrefix.length()) {
        selected = true;
        matched = matched || karrPrefixMatches(device.rawPayload, fingerprint.rawPrefix);
    }
    return selected && matched;
}

KarrMatchResult evaluateKarrCandidate(const BleScanDevice &device,
                                      const KarrScannerSettings &settings) {
    KarrMatchResult result;
    const auto makeMatch = [](int score, const char *label, const char *rule) {
        KarrMatchResult match;
        match.matched = true;
        match.confidenceScore = score;
        match.confidenceLabel = label;
        match.matchedRule = rule;
        return match;
    };
    String name = device.name;
    name.toUpperCase();

    if (name.indexOf("KARR") >= 0 || name.indexOf("SWDS") >= 0) {
        return makeMatch(100, "High", name.indexOf("KARR") >= 0 ? "Name contains KARR" : "Name contains SWDS");
    }
    for (uint8_t i = 0; i < settings.fingerprintCount; ++i) {
        if (fingerprintMatches(device, settings.fingerprints[i])) {
            return makeMatch(95, "High", "Saved fingerprint");
        }
    }
    for (uint8_t i = 0; i < KARR_MAX_MAC_PREFIXES; ++i) {
        if (karrPrefixMatches(device.address, settings.macPrefixes[i])) {
            return makeMatch(70, "Custom", "Custom MAC prefix");
        }
    }
    if ((settings.matchQt && name.startsWith("QT")) || (settings.matchDr && name.startsWith("DR"))) {
        return makeMatch(40, "Possible", name.startsWith("QT") ? "Provisional QT name prefix" : "Provisional DR name prefix");
    }
    return result;
}

const char *karrAddressTypeLabel(uint8_t addressType) {
    switch (addressType) {
        case 0: return "Public";
        case 1: return "Random";
        case 2: return "Public identity";
        case 3: return "Random identity";
        default: return "Unknown";
    }
}

const char *karrProximityLabel(int rssi) {
    if (rssi >= -50) return "Very close";
    if (rssi >= -70) return "Nearby";
    return "Weak";
}
