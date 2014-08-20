-- =============================================
-- Cybersecurity Intelligence Platform - Database Schema
-- Version: 1.0
-- Created: 2026-01-30
-- =============================================

USE master;
GO

-- Create database if it doesn't exist
IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = 'CyberSecurityDW')
BEGIN
    CREATE DATABASE CyberSecurityDW;
    PRINT 'Database CyberSecurityDW created successfully.';
END
ELSE
BEGIN
    PRINT 'Database CyberSecurityDW already exists.';
END
GO

USE CyberSecurityDW;
GO

-- Create schemas
IF NOT EXISTS (SELECT * FROM sys.schemas WHERE name = 'staging')
    EXEC('CREATE SCHEMA staging');

IF NOT EXISTS (SELECT * FROM sys.schemas WHERE name = 'dw')
    EXEC('CREATE SCHEMA dw');

IF NOT EXISTS (SELECT * FROM sys.schemas WHERE name = 'control')
    EXEC('CREATE SCHEMA control');

IF NOT EXISTS (SELECT * FROM sys.schemas WHERE name = 'audit')
    EXEC('CREATE SCHEMA audit');

IF NOT EXISTS (SELECT * FROM sys.schemas WHERE name = 'threat')
    EXEC('CREATE SCHEMA threat');

IF NOT EXISTS (SELECT * FROM sys.schemas WHERE name = 'compliance')
    EXEC('CREATE SCHEMA compliance');

PRINT 'Schemas created successfully.';
GO

-- =============================================
-- CONTROL FRAMEWORK TABLES
-- =============================================

-- Control table for package execution
CREATE TABLE control.PackageExecution (
    ExecutionID BIGINT IDENTITY(1,1) PRIMARY KEY,
    PackageName NVARCHAR(255) NOT NULL,
    StartTime DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    EndTime DATETIME2(7) NULL,
    Status NVARCHAR(50) NOT NULL DEFAULT 'Running',
    RecordsProcessed BIGINT NULL,
    ErrorMessage NVARCHAR(MAX) NULL,
    CreatedBy NVARCHAR(100) NOT NULL DEFAULT SYSTEM_USER
);

-- Configuration table
CREATE TABLE control.Configuration (
    ConfigID INT IDENTITY(1,1) PRIMARY KEY,
    ConfigKey NVARCHAR(100) NOT NULL UNIQUE,
    ConfigValue NVARCHAR(500) NOT NULL,
    Description NVARCHAR(255) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    ModifiedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Data lineage tracking
CREATE TABLE audit.DataLineage (
    LineageID BIGINT IDENTITY(1,1) PRIMARY KEY,
    SourceSystem NVARCHAR(100) NOT NULL,
    SourceTable NVARCHAR(100) NOT NULL,
    TargetTable NVARCHAR(100) NOT NULL,
    TransformationRule NVARCHAR(MAX) NULL,
    ExecutionID BIGINT NOT NULL,
    ProcessedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (ExecutionID) REFERENCES control.PackageExecution(ExecutionID)
);

-- Security event processing status
CREATE TABLE control.EventProcessingStatus (
    StatusID BIGINT IDENTITY(1,1) PRIMARY KEY,
    SourceSystem NVARCHAR(100) NOT NULL,
    LastProcessedTime DATETIME2(7) NOT NULL,
    EventsProcessed BIGINT NOT NULL DEFAULT 0,
    ProcessingStatus NVARCHAR(50) NOT NULL DEFAULT 'Active',
    LastError NVARCHAR(MAX) NULL,
    UpdatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

PRINT 'Control framework tables created successfully.';
GO

-- =============================================
-- STAGING TABLES
-- =============================================

-- Staging: Security Events
CREATE TABLE staging.SecurityEvents (
    EventID NVARCHAR(100) NOT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    EventTime DATETIME2(7) NOT NULL,
    EventType NVARCHAR(100) NOT NULL,
    Severity NVARCHAR(20) NULL,
    SourceIP NVARCHAR(45) NULL,
    DestinationIP NVARCHAR(45) NULL,
    SourcePort INT NULL,
    DestinationPort INT NULL,
    Protocol NVARCHAR(20) NULL,
    UserName NVARCHAR(255) NULL,
    HostName NVARCHAR(255) NULL,
    ProcessName NVARCHAR(255) NULL,
    CommandLine NVARCHAR(MAX) NULL,
    EventDescription NVARCHAR(MAX) NULL,
    RawLog NVARCHAR(MAX) NULL,
    GeoLocation NVARCHAR(100) NULL,
    ThreatScore DECIMAL(5,2) NULL,
    LoadDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Staging: Network Traffic
CREATE TABLE staging.NetworkTraffic (
    TrafficID NVARCHAR(100) NOT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    Timestamp DATETIME2(7) NOT NULL,
    SourceIP NVARCHAR(45) NOT NULL,
    DestinationIP NVARCHAR(45) NOT NULL,
    SourcePort INT NULL,
    DestinationPort INT NULL,
    Protocol NVARCHAR(20) NULL,
    BytesSent BIGINT NULL,
    BytesReceived BIGINT NULL,
    PacketsSent BIGINT NULL,
    PacketsReceived BIGINT NULL,
    Duration DECIMAL(10,3) NULL,
    Action NVARCHAR(50) NULL,
    RuleName NVARCHAR(255) NULL,
    DeviceName NVARCHAR(255) NULL,
    LoadDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Staging: Vulnerabilities
CREATE TABLE staging.Vulnerabilities (
    VulnerabilityID NVARCHAR(100) NOT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    ScanDate DATETIME2(7) NOT NULL,
    HostName NVARCHAR(255) NOT NULL,
    IPAddress NVARCHAR(45) NULL,
    CVEID NVARCHAR(50) NULL,
    CVSSScore DECIMAL(3,1) NULL,
    CVSSVector NVARCHAR(255) NULL,
    Severity NVARCHAR(20) NULL,
    VulnerabilityName NVARCHAR(500) NULL,
    Description NVARCHAR(MAX) NULL,
    Solution NVARCHAR(MAX) NULL,
    Port INT NULL,
    Service NVARCHAR(100) NULL,
    OperatingSystem NVARCHAR(255) NULL,
    AssetOwner NVARCHAR(255) NULL,
    BusinessUnit NVARCHAR(255) NULL,
    Status NVARCHAR(50) NULL,
    FirstDetected DATETIME2(7) NULL,
    LastSeen DATETIME2(7) NULL,
    LoadDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Staging: Threat Intelligence
CREATE TABLE staging.ThreatIntelligence (
    IOC_ID NVARCHAR(100) NOT NULL,
    SourceFeed NVARCHAR(100) NOT NULL,
    IOCType NVARCHAR(50) NOT NULL,
    IOCValue NVARCHAR(500) NOT NULL,
    ThreatType NVARCHAR(100) NULL,
    Confidence DECIMAL(5,2) NULL,
    Severity NVARCHAR(20) NULL,
    ThreatActor NVARCHAR(255) NULL,
    Campaign NVARCHAR(255) NULL,
    Malware NVARCHAR(255) NULL,
    TTP NVARCHAR(255) NULL,
    Description NVARCHAR(MAX) NULL,
    Tags NVARCHAR(500) NULL,
    FirstSeen DATETIME2(7) NULL,
    LastSeen DATETIME2(7) NULL,
    ExpirationDate DATETIME2(7) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    LoadDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Staging: Security Incidents
CREATE TABLE staging.SecurityIncidents (
    IncidentID NVARCHAR(100) NOT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    IncidentNumber NVARCHAR(100) NULL,
    Title NVARCHAR(500) NOT NULL,
    Description NVARCHAR(MAX) NULL,
    IncidentType NVARCHAR(100) NULL,
    Severity NVARCHAR(20) NULL,
    Priority NVARCHAR(20) NULL,
    Status NVARCHAR(50) NULL,
    AssignedTo NVARCHAR(255) NULL,
    ReportedBy NVARCHAR(255) NULL,
    AffectedSystems NVARCHAR(MAX) NULL,
    BusinessImpact NVARCHAR(MAX) NULL,
    CreatedDate DATETIME2(7) NULL,
    DetectedDate DATETIME2(7) NULL,
    ResolvedDate DATETIME2(7) NULL,
    ClosedDate DATETIME2(7) NULL,
    ResolutionNotes NVARCHAR(MAX) NULL,
    LoadDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Staging: User Activities
CREATE TABLE staging.UserActivities (
    ActivityID NVARCHAR(100) NOT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    Timestamp DATETIME2(7) NOT NULL,
    UserName NVARCHAR(255) NOT NULL,
    UserDomain NVARCHAR(255) NULL,
    ActivityType NVARCHAR(100) NOT NULL,
    Application NVARCHAR(255) NULL,
    SourceIP NVARCHAR(45) NULL,
    DestinationIP NVARCHAR(45) NULL,
    HostName NVARCHAR(255) NULL,
    ResourceAccessed NVARCHAR(500) NULL,
    Action NVARCHAR(100) NULL,
    Result NVARCHAR(50) NULL,
    RiskScore DECIMAL(5,2) NULL,
    GeoLocation NVARCHAR(100) NULL,
    UserAgent NVARCHAR(500) NULL,
    SessionID NVARCHAR(255) NULL,
    LoadDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Staging: Assets
CREATE TABLE staging.Assets (
    AssetID NVARCHAR(100) NOT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    AssetName NVARCHAR(255) NOT NULL,
    AssetType NVARCHAR(100) NULL,
    IPAddress NVARCHAR(45) NULL,
    MACAddress NVARCHAR(17) NULL,
    HostName NVARCHAR(255) NULL,
    OperatingSystem NVARCHAR(255) NULL,
    OSVersion NVARCHAR(100) NULL,
    Department NVARCHAR(255) NULL,
    Owner NVARCHAR(255) NULL,
    Location NVARCHAR(255) NULL,
    Criticality NVARCHAR(20) NULL,
    BusinessFunction NVARCHAR(255) NULL,
    LastSeen DATETIME2(7) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    LoadDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

PRINT 'Staging tables created successfully.';
GO
-- =============================================
-- DIMENSION TABLES
-- =============================================

-- Dimension: Date and Time
CREATE TABLE dw.DimDate (
    DateKey INT PRIMARY KEY,
    Date DATETIME2(7) NOT NULL,
    Year INT NOT NULL,
    Quarter INT NOT NULL,
    Month INT NOT NULL,
    MonthName NVARCHAR(20) NOT NULL,
    Day INT NOT NULL,
    DayOfWeek INT NOT NULL,
    DayName NVARCHAR(20) NOT NULL,
    WeekOfYear INT NOT NULL,
    IsWeekend BIT NOT NULL,
    IsHoliday BIT NOT NULL DEFAULT 0,
    FiscalYear INT NOT NULL,
    FiscalQuarter INT NOT NULL,
    FiscalMonth INT NOT NULL
);

-- Dimension: Time (for intraday analysis)
CREATE TABLE dw.DimTime (
    TimeKey INT PRIMARY KEY,
    Time TIME(0) NOT NULL,
    Hour INT NOT NULL,
    Minute INT NOT NULL,
    Second INT NOT NULL,
    HourName NVARCHAR(20) NOT NULL,
    DayPeriod NVARCHAR(10) NOT NULL, -- AM/PM
    BusinessHours BIT NOT NULL DEFAULT 0
);

-- Dimension: Assets
CREATE TABLE dw.DimAsset (
    AssetKey INT IDENTITY(1,1) PRIMARY KEY,
    AssetID NVARCHAR(100) NOT NULL,
    AssetName NVARCHAR(255) NOT NULL,
    AssetType NVARCHAR(100) NULL,
    IPAddress NVARCHAR(45) NULL,
    MACAddress NVARCHAR(17) NULL,
    HostName NVARCHAR(255) NULL,
    OperatingSystem NVARCHAR(255) NULL,
    OSVersion NVARCHAR(100) NULL,
    Department NVARCHAR(255) NULL,
    Owner NVARCHAR(255) NULL,
    Location NVARCHAR(255) NULL,
    Criticality NVARCHAR(20) NULL,
    BusinessFunction NVARCHAR(255) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    EffectiveDate DATETIME2(7) NOT NULL,
    ExpiryDate DATETIME2(7) NULL,
    IsCurrent BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    ModifiedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Dimension: Users
CREATE TABLE dw.DimUser (
    UserKey INT IDENTITY(1,1) PRIMARY KEY,
    UserName NVARCHAR(255) NOT NULL,
    UserDomain NVARCHAR(255) NULL,
    FullName NVARCHAR(500) NULL,
    Email NVARCHAR(255) NULL,
    Department NVARCHAR(255) NULL,
    JobTitle NVARCHAR(255) NULL,
    Manager NVARCHAR(255) NULL,
    UserType NVARCHAR(50) NULL, -- Employee, Contractor, Service Account
    RiskLevel NVARCHAR(20) NULL,
    IsPrivileged BIT NOT NULL DEFAULT 0,
    IsActive BIT NOT NULL DEFAULT 1,
    EffectiveDate DATETIME2(7) NOT NULL,
    ExpiryDate DATETIME2(7) NULL,
    IsCurrent BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    ModifiedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Dimension: Threat Intelligence
CREATE TABLE dw.DimThreatIntelligence (
    ThreatKey INT IDENTITY(1,1) PRIMARY KEY,
    IOC_ID NVARCHAR(100) NOT NULL,
    IOCType NVARCHAR(50) NOT NULL,
    IOCValue NVARCHAR(500) NOT NULL,
    ThreatType NVARCHAR(100) NULL,
    ThreatActor NVARCHAR(255) NULL,
    Campaign NVARCHAR(255) NULL,
    Malware NVARCHAR(255) NULL,
    TTP NVARCHAR(255) NULL,
    Confidence DECIMAL(5,2) NULL,
    Severity NVARCHAR(20) NULL,
    SourceFeed NVARCHAR(100) NOT NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    EffectiveDate DATETIME2(7) NOT NULL,
    ExpiryDate DATETIME2(7) NULL,
    IsCurrent BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    ModifiedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Dimension: Vulnerabilities
CREATE TABLE dw.DimVulnerability (
    VulnerabilityKey INT IDENTITY(1,1) PRIMARY KEY,
    CVEID NVARCHAR(50) NOT NULL,
    VulnerabilityName NVARCHAR(500) NOT NULL,
    CVSSScore DECIMAL(3,1) NULL,
    CVSSVector NVARCHAR(255) NULL,
    Severity NVARCHAR(20) NULL,
    VulnerabilityType NVARCHAR(100) NULL,
    Description NVARCHAR(MAX) NULL,
    Solution NVARCHAR(MAX) NULL,
    PublishedDate DATETIME2(7) NULL,
    ModifiedDate DATETIME2(7) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Dimension: Geographic Location
CREATE TABLE dw.DimGeography (
    GeographyKey INT IDENTITY(1,1) PRIMARY KEY,
    IPAddress NVARCHAR(45) NOT NULL,
    Country NVARCHAR(100) NULL,
    Region NVARCHAR(100) NULL,
    City NVARCHAR(100) NULL,
    Latitude DECIMAL(10,8) NULL,
    Longitude DECIMAL(11,8) NULL,
    ISP NVARCHAR(255) NULL,
    Organization NVARCHAR(255) NULL,
    ThreatLevel NVARCHAR(20) NULL,
    IsInternal BIT NOT NULL DEFAULT 0,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    ModifiedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

PRINT 'Dimension tables created successfully.';
GO

-- =============================================
-- FACT TABLES
-- =============================================

-- Fact: Security Events
CREATE TABLE dw.FactSecurityEvent (
    SecurityEventKey BIGINT IDENTITY(1,1) PRIMARY KEY,
    EventID NVARCHAR(100) NOT NULL,
    DateKey INT NOT NULL,
    TimeKey INT NOT NULL,
    AssetKey INT NULL,
    UserKey INT NULL,
    SourceGeographyKey INT NULL,
    DestinationGeographyKey INT NULL,
    ThreatKey INT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    EventType NVARCHAR(100) NOT NULL,
    Severity NVARCHAR(20) NULL,
    SourcePort INT NULL,
    DestinationPort INT NULL,
    Protocol NVARCHAR(20) NULL,
    ProcessName NVARCHAR(255) NULL,
    ThreatScore DECIMAL(5,2) NULL,
    EventCount INT NOT NULL DEFAULT 1,
    IsBlocked BIT NOT NULL DEFAULT 0,
    IsInvestigated BIT NOT NULL DEFAULT 0,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (DateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (TimeKey) REFERENCES dw.DimTime(TimeKey),
    FOREIGN KEY (AssetKey) REFERENCES dw.DimAsset(AssetKey),
    FOREIGN KEY (UserKey) REFERENCES dw.DimUser(UserKey),
    FOREIGN KEY (SourceGeographyKey) REFERENCES dw.DimGeography(GeographyKey),
    FOREIGN KEY (DestinationGeographyKey) REFERENCES dw.DimGeography(GeographyKey),
    FOREIGN KEY (ThreatKey) REFERENCES dw.DimThreatIntelligence(ThreatKey)
);

-- Fact: Network Traffic
CREATE TABLE dw.FactNetworkTraffic (
    NetworkTrafficKey BIGINT IDENTITY(1,1) PRIMARY KEY,
    TrafficID NVARCHAR(100) NOT NULL,
    DateKey INT NOT NULL,
    TimeKey INT NOT NULL,
    SourceGeographyKey INT NULL,
    DestinationGeographyKey INT NULL,
    SourceAssetKey INT NULL,
    DestinationAssetKey INT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    SourcePort INT NULL,
    DestinationPort INT NULL,
    Protocol NVARCHAR(20) NULL,
    BytesSent BIGINT NULL,
    BytesReceived BIGINT NULL,
    PacketsSent BIGINT NULL,
    PacketsReceived BIGINT NULL,
    Duration DECIMAL(10,3) NULL,
    Action NVARCHAR(50) NULL,
    RuleName NVARCHAR(255) NULL,
    ConnectionCount INT NOT NULL DEFAULT 1,
    IsBlocked BIT NOT NULL DEFAULT 0,
    IsSuspicious BIT NOT NULL DEFAULT 0,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (DateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (TimeKey) REFERENCES dw.DimTime(TimeKey),
    FOREIGN KEY (SourceGeographyKey) REFERENCES dw.DimGeography(GeographyKey),
    FOREIGN KEY (DestinationGeographyKey) REFERENCES dw.DimGeography(GeographyKey),
    FOREIGN KEY (SourceAssetKey) REFERENCES dw.DimAsset(AssetKey),
    FOREIGN KEY (DestinationAssetKey) REFERENCES dw.DimAsset(AssetKey)
);

-- Fact: Vulnerabilities
CREATE TABLE dw.FactVulnerabilityAssessment (
    VulnerabilityAssessmentKey BIGINT IDENTITY(1,1) PRIMARY KEY,
    VulnerabilityID NVARCHAR(100) NOT NULL,
    ScanDateKey INT NOT NULL,
    AssetKey INT NOT NULL,
    VulnerabilityKey INT NOT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    Port INT NULL,
    Service NVARCHAR(100) NULL,
    Status NVARCHAR(50) NULL,
    FirstDetectedDateKey INT NULL,
    LastSeenDateKey INT NULL,
    DaysOpen AS (CASE WHEN LastSeenDateKey IS NOT NULL AND FirstDetectedDateKey IS NOT NULL 
                      THEN DATEDIFF(day, 
                           CAST(CAST(FirstDetectedDateKey AS VARCHAR(8)) AS DATE),
                           CAST(CAST(LastSeenDateKey AS VARCHAR(8)) AS DATE))
                      ELSE NULL END),
    VulnerabilityCount INT NOT NULL DEFAULT 1,
    IsPatched BIT NOT NULL DEFAULT 0,
    IsExploitable BIT NOT NULL DEFAULT 0,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (ScanDateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (AssetKey) REFERENCES dw.DimAsset(AssetKey),
    FOREIGN KEY (VulnerabilityKey) REFERENCES dw.DimVulnerability(VulnerabilityKey),
    FOREIGN KEY (FirstDetectedDateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (LastSeenDateKey) REFERENCES dw.DimDate(DateKey)
);

-- Fact: Security Incidents
CREATE TABLE dw.FactSecurityIncident (
    SecurityIncidentKey BIGINT IDENTITY(1,1) PRIMARY KEY,
    IncidentID NVARCHAR(100) NOT NULL,
    IncidentNumber NVARCHAR(100) NULL,
    CreatedDateKey INT NOT NULL,
    DetectedDateKey INT NULL,
    ResolvedDateKey INT NULL,
    ClosedDateKey INT NULL,
    AssignedUserKey INT NULL,
    ReportedUserKey INT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    IncidentType NVARCHAR(100) NULL,
    Severity NVARCHAR(20) NULL,
    Priority NVARCHAR(20) NULL,
    Status NVARCHAR(50) NULL,
    TimeToDetection AS (CASE WHEN DetectedDateKey IS NOT NULL AND CreatedDateKey IS NOT NULL 
                             THEN DATEDIFF(hour, 
                                  CAST(CAST(CreatedDateKey AS VARCHAR(8)) AS DATE),
                                  CAST(CAST(DetectedDateKey AS VARCHAR(8)) AS DATE))
                             ELSE NULL END),
    TimeToResolution AS (CASE WHEN ResolvedDateKey IS NOT NULL AND DetectedDateKey IS NOT NULL 
                              THEN DATEDIFF(hour, 
                                   CAST(CAST(DetectedDateKey AS VARCHAR(8)) AS DATE),
                                   CAST(CAST(ResolvedDateKey AS VARCHAR(8)) AS DATE))
                              ELSE NULL END),
    IncidentCount INT NOT NULL DEFAULT 1,
    IsEscalated BIT NOT NULL DEFAULT 0,
    IsCompliance BIT NOT NULL DEFAULT 0,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (CreatedDateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (DetectedDateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (ResolvedDateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (ClosedDateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (AssignedUserKey) REFERENCES dw.DimUser(UserKey),
    FOREIGN KEY (ReportedUserKey) REFERENCES dw.DimUser(UserKey)
);

-- Fact: User Activities
CREATE TABLE dw.FactUserActivity (
    UserActivityKey BIGINT IDENTITY(1,1) PRIMARY KEY,
    ActivityID NVARCHAR(100) NOT NULL,
    DateKey INT NOT NULL,
    TimeKey INT NOT NULL,
    UserKey INT NOT NULL,
    AssetKey INT NULL,
    SourceGeographyKey INT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    ActivityType NVARCHAR(100) NOT NULL,
    Application NVARCHAR(255) NULL,
    Action NVARCHAR(100) NULL,
    Result NVARCHAR(50) NULL,
    RiskScore DECIMAL(5,2) NULL,
    SessionID NVARCHAR(255) NULL,
    ActivityCount INT NOT NULL DEFAULT 1,
    IsSuccessful BIT NOT NULL DEFAULT 1,
    IsAnomalous BIT NOT NULL DEFAULT 0,
    IsPrivileged BIT NOT NULL DEFAULT 0,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (DateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (TimeKey) REFERENCES dw.DimTime(TimeKey),
    FOREIGN KEY (UserKey) REFERENCES dw.DimUser(UserKey),
    FOREIGN KEY (AssetKey) REFERENCES dw.DimAsset(AssetKey),
    FOREIGN KEY (SourceGeographyKey) REFERENCES dw.DimGeography(GeographyKey)
);

-- Fact: Threat Intelligence Matches
CREATE TABLE dw.FactThreatMatch (
    ThreatMatchKey BIGINT IDENTITY(1,1) PRIMARY KEY,
    MatchID NVARCHAR(100) NOT NULL,
    DateKey INT NOT NULL,
    TimeKey INT NOT NULL,
    ThreatKey INT NOT NULL,
    AssetKey INT NULL,
    UserKey INT NULL,
    GeographyKey INT NULL,
    SourceSystem NVARCHAR(100) NOT NULL,
    MatchType NVARCHAR(100) NOT NULL, -- IP, Domain, Hash, URL, etc.
    MatchValue NVARCHAR(500) NOT NULL,
    Confidence DECIMAL(5,2) NULL,
    Action NVARCHAR(50) NULL, -- Blocked, Allowed, Monitored
    MatchCount INT NOT NULL DEFAULT 1,
    IsBlocked BIT NOT NULL DEFAULT 0,
    IsInvestigated BIT NOT NULL DEFAULT 0,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (DateKey) REFERENCES dw.DimDate(DateKey),
    FOREIGN KEY (TimeKey) REFERENCES dw.DimTime(TimeKey),
    FOREIGN KEY (ThreatKey) REFERENCES dw.DimThreatIntelligence(ThreatKey),
    FOREIGN KEY (AssetKey) REFERENCES dw.DimAsset(AssetKey),
    FOREIGN KEY (UserKey) REFERENCES dw.DimUser(UserKey),
    FOREIGN KEY (GeographyKey) REFERENCES dw.DimGeography(GeographyKey)
);

PRINT 'Fact tables created successfully.';
GO

-- =============================================
-- THREAT INTELLIGENCE TABLES
-- =============================================

-- Threat Actors
CREATE TABLE threat.ThreatActors (
    ActorID INT IDENTITY(1,1) PRIMARY KEY,
    ActorName NVARCHAR(255) NOT NULL,
    ActorType NVARCHAR(100) NULL, -- Nation State, Criminal, Hacktivist, etc.
    Country NVARCHAR(100) NULL,
    Description NVARCHAR(MAX) NULL,
    KnownAliases NVARCHAR(500) NULL,
    FirstSeen DATETIME2(7) NULL,
    LastSeen DATETIME2(7) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    ModifiedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- MITRE ATT&CK Framework
CREATE TABLE threat.MitreAttack (
    TechniqueID NVARCHAR(20) PRIMARY KEY,
    TechniqueName NVARCHAR(255) NOT NULL,
    Tactic NVARCHAR(100) NOT NULL,
    SubTechnique NVARCHAR(255) NULL,
    Description NVARCHAR(MAX) NULL,
    Platform NVARCHAR(255) NULL,
    DataSources NVARCHAR(500) NULL,
    Detection NVARCHAR(MAX) NULL,
    Mitigation NVARCHAR(MAX) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    ModifiedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

PRINT 'Threat intelligence tables created successfully.';
GO

-- =============================================
-- COMPLIANCE TABLES
-- =============================================

-- Compliance Frameworks
CREATE TABLE compliance.Frameworks (
    FrameworkID INT IDENTITY(1,1) PRIMARY KEY,
    FrameworkName NVARCHAR(100) NOT NULL,
    Version NVARCHAR(50) NULL,
    Description NVARCHAR(MAX) NULL,
    EffectiveDate DATETIME2(7) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE()
);

-- Compliance Controls
CREATE TABLE compliance.Controls (
    ControlID INT IDENTITY(1,1) PRIMARY KEY,
    FrameworkID INT NOT NULL,
    ControlNumber NVARCHAR(50) NOT NULL,
    ControlName NVARCHAR(255) NOT NULL,
    Description NVARCHAR(MAX) NULL,
    ControlType NVARCHAR(100) NULL,
    Criticality NVARCHAR(20) NULL,
    IsActive BIT NOT NULL DEFAULT 1,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (FrameworkID) REFERENCES compliance.Frameworks(FrameworkID)
);

-- Compliance Assessments
CREATE TABLE compliance.Assessments (
    AssessmentID INT IDENTITY(1,1) PRIMARY KEY,
    ControlID INT NOT NULL,
    AssetKey INT NULL,
    AssessmentDate DATETIME2(7) NOT NULL,
    Status NVARCHAR(50) NOT NULL, -- Compliant, Non-Compliant, Not Applicable
    Score DECIMAL(5,2) NULL,
    Evidence NVARCHAR(MAX) NULL,
    Findings NVARCHAR(MAX) NULL,
    Remediation NVARCHAR(MAX) NULL,
    AssessedBy NVARCHAR(255) NULL,
    NextAssessmentDate DATETIME2(7) NULL,
    CreatedDate DATETIME2(7) NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (ControlID) REFERENCES compliance.Controls(ControlID),
    FOREIGN KEY (AssetKey) REFERENCES dw.DimAsset(AssetKey)
);

PRINT 'Compliance tables created successfully.';
GO

-- =============================================
-- INDEXES FOR PERFORMANCE
-- =============================================

-- Staging table indexes
CREATE NONCLUSTERED INDEX IX_Staging_SecurityEvents_EventTime ON staging.SecurityEvents(EventTime);
CREATE NONCLUSTERED INDEX IX_Staging_SecurityEvents_SourceIP ON staging.SecurityEvents(SourceIP);
CREATE NONCLUSTERED INDEX IX_Staging_NetworkTraffic_Timestamp ON staging.NetworkTraffic(Timestamp);
CREATE NONCLUSTERED INDEX IX_Staging_Vulnerabilities_ScanDate ON staging.Vulnerabilities(ScanDate);
CREATE NONCLUSTERED INDEX IX_Staging_ThreatIntelligence_IOCValue ON staging.ThreatIntelligence(IOCValue);
CREATE NONCLUSTERED INDEX IX_Staging_UserActivities_Timestamp ON staging.UserActivities(Timestamp);

-- Dimension table indexes
CREATE UNIQUE NONCLUSTERED INDEX IX_DimAsset_AssetID_Current ON dw.DimAsset(AssetID) WHERE IsCurrent = 1;
CREATE UNIQUE NONCLUSTERED INDEX IX_DimUser_UserName_Current ON dw.DimUser(UserName) WHERE IsCurrent = 1;
CREATE UNIQUE NONCLUSTERED INDEX IX_DimThreatIntelligence_IOCValue_Current ON dw.DimThreatIntelligence(IOCValue) WHERE IsCurrent = 1;
CREATE UNIQUE NONCLUSTERED INDEX IX_DimVulnerability_CVEID ON dw.DimVulnerability(CVEID);
CREATE NONCLUSTERED INDEX IX_DimGeography_IPAddress ON dw.DimGeography(IPAddress);

-- Fact table indexes
CREATE NONCLUSTERED INDEX IX_FactSecurityEvent_DateKey_TimeKey ON dw.FactSecurityEvent(DateKey, TimeKey);
CREATE NONCLUSTERED INDEX IX_FactSecurityEvent_AssetKey ON dw.FactSecurityEvent(AssetKey);
CREATE NONCLUSTERED INDEX IX_FactSecurityEvent_ThreatKey ON dw.FactSecurityEvent(ThreatKey);
CREATE NONCLUSTERED INDEX IX_FactNetworkTraffic_DateKey_TimeKey ON dw.FactNetworkTraffic(DateKey, TimeKey);
CREATE NONCLUSTERED INDEX IX_FactVulnerabilityAssessment_AssetKey_VulnerabilityKey ON dw.FactVulnerabilityAssessment(AssetKey, VulnerabilityKey);
CREATE NONCLUSTERED INDEX IX_FactUserActivity_UserKey_DateKey ON dw.FactUserActivity(UserKey, DateKey);
CREATE NONCLUSTERED INDEX IX_FactThreatMatch_ThreatKey_DateKey ON dw.FactThreatMatch(ThreatKey, DateKey);

PRINT 'Indexes created successfully.';
GO

-- Insert initial configuration values
INSERT INTO control.Configuration (ConfigKey, ConfigValue, Description) VALUES
('ETL_BatchSize', '50000', 'Default batch size for security event processing'),
('ETL_TimeoutMinutes', '120', 'Default timeout for ETL packages in minutes'),
('DataRetentionDays', '2555', 'Number of days to retain security data (7 years)'),
('EnableRealTimeProcessing', '1', 'Enable real-time security event processing'),
('ThreatIntelligenceRefreshHours', '4', 'Hours between threat intelligence feed updates'),
('MaxThreatScore', '100', 'Maximum threat score for normalization'),
('ComplianceAssessmentDays', '90', 'Days between compliance assessments'),
('IncidentRetentionYears', '7', 'Years to retain security incident data');

-- Insert initial compliance frameworks
INSERT INTO compliance.Frameworks (FrameworkName, Version, Description, EffectiveDate) VALUES
('NIST Cybersecurity Framework', '1.1', 'NIST Framework for Improving Critical Infrastructure Cybersecurity', '2018-04-16'),
('ISO 27001', '2013', 'Information Security Management Systems Requirements', '2013-10-01'),
('SOC 2', 'Type II', 'Service Organization Control 2 Type II', '2017-05-01'),
('PCI DSS', '4.0', 'Payment Card Industry Data Security Standard', '2022-03-31'),
('GDPR', '2018', 'General Data Protection Regulation', '2018-05-25');

PRINT 'Initial configuration and reference data inserted successfully.';
PRINT 'Database schema creation completed successfully.';
GO