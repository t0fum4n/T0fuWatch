#pragma once

#include <Arduino.h>

// Bounded records keep the scanner suitable for the watch's constrained heap.
static constexpr uint8_t KARR_MAX_DEVICES = 24;
static constexpr uint8_t KARR_MAX_FINGERPRINTS = 6;
static constexpr uint8_t KARR_MAX_MAC_PREFIXES = 4;

struct KarrFingerprint {
    String namePrefix;
    String addressPrefix;
    uint8_t addressType = 0xff;
    String serviceUuid;
    String manufacturerPrefix;
    String serviceDataPrefix;
    String rawPrefix;
};

struct KarrScannerSettings {
    bool activeScan = true;
    bool showAllDevices = false;
    bool matchQt = true;
    bool matchDr = true;
    bool vibrationAlert = false;
    int minimumRssi = -95;
    uint16_t scanDurationSeconds = 30;
    uint16_t staleTimeoutSeconds = 20;
    String macPrefixes[KARR_MAX_MAC_PREFIXES];
    KarrFingerprint fingerprints[KARR_MAX_FINGERPRINTS];
    uint8_t fingerprintCount = 0;
};

struct BleScanDevice {
    String address;
    String name;
    uint8_t addressType = 0xff;
    int currentRssi = -127;
    int strongestRssi = -127;
    uint32_t firstSeenMs = 0;
    uint32_t lastSeenMs = 0;
    bool isCandidate = false;
    String confidence;
    String matchedRule;
    String serviceUuids;
    String manufacturerData;
    String serviceData;
    String rawPayload;
};

struct KarrMatchResult {
    bool matched = false;
    int confidenceScore = 0;
    String confidenceLabel = "Unknown";
    String matchedRule;
};

KarrMatchResult evaluateKarrCandidate(const BleScanDevice &device,
                                      const KarrScannerSettings &settings);
const char *karrAddressTypeLabel(uint8_t addressType);
const char *karrProximityLabel(int rssi);
bool karrPrefixMatches(const String &value, const String &prefix);
