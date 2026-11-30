-- Install before enabling chunk writes in services/intelligence/release-settings.js.
CREATE TABLE IF NOT EXISTS StackCTRLIntelligencePayloadChunks (
    ID BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    CompanyID BIGINT NOT NULL,
    OwnerType VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    OwnerID BIGINT NOT NULL,
    DocumentHash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    Ordinal INT UNSIGNED NOT NULL,
    Payload MEDIUMTEXT CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    UNIQUE KEY ix_intelligence_payload_document (CompanyID, OwnerType, OwnerID, DocumentHash, Ordinal)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
