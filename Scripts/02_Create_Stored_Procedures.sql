-- =====================================================
-- Cybersecurity Intelligence Platform - Stored Procedures
-- Version: 1.0
-- Created: 2026-01-30
-- =====================================================

USE CyberSecurityDW;
GO

-- =====================================================
-- ETL Control and Logging Procedures
-- =====================================================

-- Start Package Execution
CREATE OR ALTER PROCEDURE control.sp_StartPackageExecution
    @PackageName NVARCHAR(255),
    @ExecutionID BIGINT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    
    INSERT INTO control.PackageExecution (
        PackageName,
        StartTime,
        Status,
        CreatedBy
    )
    VALUES (
        @PackageName,
        GETDATE(),
        'Running',
        SYSTEM_USER
    );
    
    SET @ExecutionID = SCOPE_IDENTITY();
    
    PRINT 'Security package execution started: ' + @PackageName + ' (ID: ' + CAST(@ExecutionID AS NVARCHAR(20)) + ')';
END
GO

-- End Package Execution
CREATE OR ALTER PROCEDURE control.sp_EndPackageExecution
    @ExecutionID BIGINT,
    @Status NVARCHAR(50),
    @RecordsProcessed BIGINT = 0,
    @ErrorMessage NVARCHAR(MAX) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    
    UPDATE control.PackageExecution
    SET EndTime = GETDATE(),
        Status = @Status,
        RecordsProcessed = @RecordsProcessed,
        ErrorMessage = @ErrorMessage
    WHERE ExecutionID = @ExecutionID;
    
    PRINT 'Security package execution completed: ' + @Status + ' (Records: ' + CAST(@RecordsProcessed AS NVARCHAR(20)) + ')';
END
GO

-- Log Data Lineage
CREATE OR ALTER PROCEDURE audit.sp_LogDataLineage
    @SourceSystem NVARCHAR(100),
    @SourceTable NVARCHAR(100),
    @TargetTable NVARCHAR(100),
    @TransformationRule NVARCHAR(MAX),
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    INSERT INTO audit.DataLineage (
        SourceSystem,
        SourceTable,
        TargetTable,
        TransformationRule,
        ExecutionID,
        ProcessedDate
    )
    VALUES (
        @SourceSystem,
        @SourceTable,
        @TargetTable,
        @TransformationRule,
        @ExecutionID,
        GETDATE()
    );
END
GO

-- =====================================================
-- Dimension Loading Procedures
-- =====================================================

-- Load Asset Dimension (SCD Type 2)
CREATE OR ALTER PROCEDURE dw.sp_LoadDimAsset
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    DECLARE @CurrentDate DATETIME2(7) = GETDATE();
    
    BEGIN TRANSACTION;
    
    TRY
        -- Handle SCD Type 2 changes
        UPDATE dw.DimAsset
        SET ExpiryDate = @CurrentDate,
            IsCurrent = 0,
            ModifiedDate = @CurrentDate
        WHERE IsCurrent = 1
          AND AssetID IN (
              SELECT a.AssetID
              FROM staging.Assets a
              INNER JOIN dw.DimAsset d ON a.AssetID = d.AssetID
              WHERE d.IsCurrent = 1
                AND (a.AssetName != d.AssetName
                     OR ISNULL(a.AssetType, '') != ISNULL(d.AssetType, '')
                     OR ISNULL(a.IPAddress, '') != ISNULL(d.IPAddress, '')
                     OR ISNULL(a.HostName, '') != ISNULL(d.HostName, '')
                     OR ISNULL(a.OperatingSystem, '') != ISNULL(d.OperatingSystem, '')
                     OR ISNULL(a.Department, '') != ISNULL(d.Department, '')
                     OR ISNULL(a.Owner, '') != ISNULL(d.Owner, '')
                     OR ISNULL(a.Criticality, '') != ISNULL(d.Criticality, ''))
          );
        
        -- Insert new and changed records
        INSERT INTO dw.DimAsset (
            AssetID, AssetName, AssetType, IPAddress, MACAddress, HostName,
            OperatingSystem, OSVersion, Department, Owner, Location,
            Criticality, BusinessFunction, IsActive, EffectiveDate, IsCurrent
        )
        SELECT 
            a.AssetID,
            a.AssetName,
            a.AssetType,
            a.IPAddress,
            a.MACAddress,
            a.HostName,
            a.OperatingSystem,
            a.OSVersion,
            a.Department,
            a.Owner,
            a.Location,
            a.Criticality,
            a.BusinessFunction,
            ISNULL(a.IsActive, 1),
            @CurrentDate,
            1
        FROM staging.Assets a
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.DimAsset d
            WHERE d.AssetID = a.AssetID
              AND d.IsCurrent = 1
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Asset Management',
            @SourceTable = 'staging.Assets',
            @TargetTable = 'dw.DimAsset',
            @TransformationRule = 'SCD Type 2 with business key AssetID',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'DimAsset loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load User Dimension (SCD Type 2)
CREATE OR ALTER PROCEDURE dw.sp_LoadDimUser
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    DECLARE @CurrentDate DATETIME2(7) = GETDATE();
    
    BEGIN TRANSACTION;
    
    TRY
        -- Extract unique users from staging data
        WITH UniqueUsers AS (
            SELECT DISTINCT
                UserName,
                UserDomain,
                UserName + ISNULL('@' + UserDomain, '') as FullUserName,
                'Unknown' as FullName,
                'Unknown' as Email,
                'Unknown' as Department,
                'Unknown' as JobTitle,
                'Unknown' as Manager,
                'Employee' as UserType,
                'Medium' as RiskLevel,
                0 as IsPrivileged,
                1 as IsActive
            FROM staging.UserActivities
            WHERE UserName IS NOT NULL
              AND UserName != ''
        )
        -- Handle SCD Type 2 changes (simplified for user activities data)
        INSERT INTO dw.DimUser (
            UserName, UserDomain, FullName, Email, Department, JobTitle,
            Manager, UserType, RiskLevel, IsPrivileged, IsActive,
            EffectiveDate, IsCurrent
        )
        SELECT 
            u.UserName,
            u.UserDomain,
            u.FullName,
            u.Email,
            u.Department,
            u.JobTitle,
            u.Manager,
            u.UserType,
            u.RiskLevel,
            u.IsPrivileged,
            u.IsActive,
            @CurrentDate,
            1
        FROM UniqueUsers u
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.DimUser d
            WHERE d.UserName = u.UserName
              AND ISNULL(d.UserDomain, '') = ISNULL(u.UserDomain, '')
              AND d.IsCurrent = 1
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Security Events',
            @SourceTable = 'staging.UserActivities',
            @TargetTable = 'dw.DimUser',
            @TransformationRule = 'Extract unique users from activity data',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'DimUser loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load Threat Intelligence Dimension (SCD Type 2)
CREATE OR ALTER PROCEDURE dw.sp_LoadDimThreatIntelligence
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    DECLARE @CurrentDate DATETIME2(7) = GETDATE();
    
    BEGIN TRANSACTION;
    
    TRY
        -- Handle SCD Type 2 changes
        UPDATE dw.DimThreatIntelligence
        SET ExpiryDate = @CurrentDate,
            IsCurrent = 0,
            ModifiedDate = @CurrentDate
        WHERE IsCurrent = 1
          AND IOC_ID IN (
              SELECT t.IOC_ID
              FROM staging.ThreatIntelligence t
              INNER JOIN dw.DimThreatIntelligence d ON t.IOC_ID = d.IOC_ID
              WHERE d.IsCurrent = 1
                AND (t.IOCValue != d.IOCValue
                     OR ISNULL(t.ThreatType, '') != ISNULL(d.ThreatType, '')
                     OR ISNULL(t.ThreatActor, '') != ISNULL(d.ThreatActor, '')
                     OR ISNULL(t.Campaign, '') != ISNULL(d.Campaign, '')
                     OR ISNULL(t.Confidence, 0) != ISNULL(d.Confidence, 0)
                     OR ISNULL(t.Severity, '') != ISNULL(d.Severity, ''))
          );
        
        -- Insert new and changed records
        INSERT INTO dw.DimThreatIntelligence (
            IOC_ID, IOCType, IOCValue, ThreatType, ThreatActor, Campaign,
            Malware, TTP, Confidence, Severity, SourceFeed, IsActive,
            EffectiveDate, IsCurrent
        )
        SELECT 
            t.IOC_ID,
            t.IOCType,
            t.IOCValue,
            t.ThreatType,
            t.ThreatActor,
            t.Campaign,
            t.Malware,
            t.TTP,
            t.Confidence,
            t.Severity,
            t.SourceFeed,
            ISNULL(t.IsActive, 1),
            @CurrentDate,
            1
        FROM staging.ThreatIntelligence t
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.DimThreatIntelligence d
            WHERE d.IOC_ID = t.IOC_ID
              AND d.IsCurrent = 1
        )
        AND t.IsActive = 1;
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Threat Intelligence Feeds',
            @SourceTable = 'staging.ThreatIntelligence',
            @TargetTable = 'dw.DimThreatIntelligence',
            @TransformationRule = 'SCD Type 2 with business key IOC_ID',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'DimThreatIntelligence loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load Vulnerability Dimension
CREATE OR ALTER PROCEDURE dw.sp_LoadDimVulnerability
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    
    BEGIN TRANSACTION;
    
    TRY
        -- Insert new vulnerabilities
        INSERT INTO dw.DimVulnerability (
            CVEID, VulnerabilityName, CVSSScore, CVSSVector, Severity,
            VulnerabilityType, Description, Solution, IsActive
        )
        SELECT DISTINCT
            ISNULL(v.CVEID, 'CVE-UNKNOWN-' + CAST(ROW_NUMBER() OVER (ORDER BY v.VulnerabilityName) AS NVARCHAR(10))),
            v.VulnerabilityName,
            v.CVSSScore,
            v.CVSSVector,
            v.Severity,
            'Application', -- Default type
            v.Description,
            v.Solution,
            1
        FROM staging.Vulnerabilities v
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.DimVulnerability d
            WHERE d.CVEID = ISNULL(v.CVEID, 'CVE-UNKNOWN-' + CAST(ROW_NUMBER() OVER (ORDER BY v.VulnerabilityName) AS NVARCHAR(10)))
        )
        AND v.VulnerabilityName IS NOT NULL;
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Vulnerability Scanner',
            @SourceTable = 'staging.Vulnerabilities',
            @TargetTable = 'dw.DimVulnerability',
            @TransformationRule = 'Insert new vulnerabilities with CVEID as business key',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'DimVulnerability loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load Geography Dimension
CREATE OR ALTER PROCEDURE dw.sp_LoadDimGeography
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    
    BEGIN TRANSACTION;
    
    TRY
        -- Extract unique IP addresses from security events and network traffic
        WITH UniqueIPs AS (
            SELECT DISTINCT SourceIP as IPAddress FROM staging.SecurityEvents WHERE SourceIP IS NOT NULL
            UNION
            SELECT DISTINCT DestinationIP FROM staging.SecurityEvents WHERE DestinationIP IS NOT NULL
            UNION
            SELECT DISTINCT SourceIP FROM staging.NetworkTraffic WHERE SourceIP IS NOT NULL
            UNION
            SELECT DISTINCT DestinationIP FROM staging.NetworkTraffic WHERE DestinationIP IS NOT NULL
            UNION
            SELECT DISTINCT SourceIP FROM staging.UserActivities WHERE SourceIP IS NOT NULL
        )
        INSERT INTO dw.DimGeography (
            IPAddress, Country, Region, City, ISP, Organization,
            ThreatLevel, IsInternal
        )
        SELECT 
            u.IPAddress,
            CASE 
                WHEN u.IPAddress LIKE '10.%' OR u.IPAddress LIKE '192.168.%' OR u.IPAddress LIKE '172.%' THEN 'Internal'
                ELSE 'Unknown'
            END as Country,
            'Unknown' as Region,
            'Unknown' as City,
            'Unknown' as ISP,
            'Unknown' as Organization,
            CASE 
                WHEN u.IPAddress LIKE '10.%' OR u.IPAddress LIKE '192.168.%' OR u.IPAddress LIKE '172.%' THEN 'Low'
                ELSE 'Medium'
            END as ThreatLevel,
            CASE 
                WHEN u.IPAddress LIKE '10.%' OR u.IPAddress LIKE '192.168.%' OR u.IPAddress LIKE '172.%' THEN 1
                ELSE 0
            END as IsInternal
        FROM UniqueIPs u
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.DimGeography g
            WHERE g.IPAddress = u.IPAddress
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Security Events',
            @SourceTable = 'Multiple staging tables',
            @TargetTable = 'dw.DimGeography',
            @TransformationRule = 'Extract unique IP addresses with basic geo classification',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'DimGeography loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO
-- =====================================================
-- Fact Table Loading Procedures
-- =====================================================

-- Load Security Event Fact
CREATE OR ALTER PROCEDURE dw.sp_LoadFactSecurityEvent
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    
    BEGIN TRANSACTION;
    
    TRY
        -- Insert new security events
        INSERT INTO dw.FactSecurityEvent (
            EventID, DateKey, TimeKey, AssetKey, UserKey, SourceGeographyKey,
            DestinationGeographyKey, ThreatKey, SourceSystem, EventType,
            Severity, SourcePort, DestinationPort, Protocol, ProcessName,
            ThreatScore, EventCount, IsBlocked
        )
        SELECT 
            se.EventID,
            CAST(FORMAT(se.EventTime, 'yyyyMMdd') AS INT) as DateKey,
            CAST(FORMAT(se.EventTime, 'HHmmss') AS INT) as TimeKey,
            da.AssetKey,
            du.UserKey,
            dgs.GeographyKey as SourceGeographyKey,
            dgd.GeographyKey as DestinationGeographyKey,
            dt.ThreatKey,
            se.SourceSystem,
            se.EventType,
            se.Severity,
            se.SourcePort,
            se.DestinationPort,
            se.Protocol,
            se.ProcessName,
            ISNULL(se.ThreatScore, 0),
            1 as EventCount,
            CASE WHEN se.EventDescription LIKE '%blocked%' OR se.EventDescription LIKE '%denied%' THEN 1 ELSE 0 END
        FROM staging.SecurityEvents se
        LEFT JOIN dw.DimAsset da ON se.HostName = da.HostName AND da.IsCurrent = 1
        LEFT JOIN dw.DimUser du ON se.UserName = du.UserName AND du.IsCurrent = 1
        LEFT JOIN dw.DimGeography dgs ON se.SourceIP = dgs.IPAddress
        LEFT JOIN dw.DimGeography dgd ON se.DestinationIP = dgd.IPAddress
        LEFT JOIN dw.DimThreatIntelligence dt ON (
            se.SourceIP = dt.IOCValue OR 
            se.DestinationIP = dt.IOCValue OR
            se.ProcessName = dt.IOCValue
        ) AND dt.IsCurrent = 1
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.FactSecurityEvent f
            WHERE f.EventID = se.EventID
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'SIEM',
            @SourceTable = 'staging.SecurityEvents',
            @TargetTable = 'dw.FactSecurityEvent',
            @TransformationRule = 'Insert security events with dimension lookups and threat correlation',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'FactSecurityEvent loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load Network Traffic Fact
CREATE OR ALTER PROCEDURE dw.sp_LoadFactNetworkTraffic
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    
    BEGIN TRANSACTION;
    
    TRY
        -- Insert new network traffic records
        INSERT INTO dw.FactNetworkTraffic (
            TrafficID, DateKey, TimeKey, SourceGeographyKey, DestinationGeographyKey,
            SourceAssetKey, DestinationAssetKey, SourceSystem, SourcePort,
            DestinationPort, Protocol, BytesSent, BytesReceived, PacketsSent,
            PacketsReceived, Duration, Action, RuleName, ConnectionCount,
            IsBlocked, IsSuspicious
        )
        SELECT 
            nt.TrafficID,
            CAST(FORMAT(nt.Timestamp, 'yyyyMMdd') AS INT) as DateKey,
            CAST(FORMAT(nt.Timestamp, 'HHmmss') AS INT) as TimeKey,
            dgs.GeographyKey as SourceGeographyKey,
            dgd.GeographyKey as DestinationGeographyKey,
            das.AssetKey as SourceAssetKey,
            dad.AssetKey as DestinationAssetKey,
            nt.SourceSystem,
            nt.SourcePort,
            nt.DestinationPort,
            nt.Protocol,
            nt.BytesSent,
            nt.BytesReceived,
            nt.PacketsSent,
            nt.PacketsReceived,
            nt.Duration,
            nt.Action,
            nt.RuleName,
            1 as ConnectionCount,
            CASE WHEN nt.Action = 'Block' OR nt.Action = 'Deny' THEN 1 ELSE 0 END,
            CASE WHEN nt.BytesSent > 1000000 OR nt.PacketsSent > 10000 THEN 1 ELSE 0 END
        FROM staging.NetworkTraffic nt
        LEFT JOIN dw.DimGeography dgs ON nt.SourceIP = dgs.IPAddress
        LEFT JOIN dw.DimGeography dgd ON nt.DestinationIP = dgd.IPAddress
        LEFT JOIN dw.DimAsset das ON nt.SourceIP = das.IPAddress AND das.IsCurrent = 1
        LEFT JOIN dw.DimAsset dad ON nt.DestinationIP = dad.IPAddress AND dad.IsCurrent = 1
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.FactNetworkTraffic f
            WHERE f.TrafficID = nt.TrafficID
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Firewall/Network Monitoring',
            @SourceTable = 'staging.NetworkTraffic',
            @TargetTable = 'dw.FactNetworkTraffic',
            @TransformationRule = 'Insert network traffic with asset and geography lookups',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'FactNetworkTraffic loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load Vulnerability Assessment Fact
CREATE OR ALTER PROCEDURE dw.sp_LoadFactVulnerabilityAssessment
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    
    BEGIN TRANSACTION;
    
    TRY
        -- Insert new vulnerability assessments
        INSERT INTO dw.FactVulnerabilityAssessment (
            VulnerabilityID, ScanDateKey, AssetKey, VulnerabilityKey,
            SourceSystem, Port, Service, Status, FirstDetectedDateKey,
            LastSeenDateKey, VulnerabilityCount, IsPatched, IsExploitable
        )
        SELECT 
            v.VulnerabilityID,
            CAST(FORMAT(v.ScanDate, 'yyyyMMdd') AS INT) as ScanDateKey,
            da.AssetKey,
            dv.VulnerabilityKey,
            v.SourceSystem,
            v.Port,
            v.Service,
            v.Status,
            CAST(FORMAT(v.FirstDetected, 'yyyyMMdd') AS INT) as FirstDetectedDateKey,
            CAST(FORMAT(v.LastSeen, 'yyyyMMdd') AS INT) as LastSeenDateKey,
            1 as VulnerabilityCount,
            CASE WHEN v.Status = 'Fixed' OR v.Status = 'Patched' THEN 1 ELSE 0 END,
            CASE WHEN v.CVSSScore >= 7.0 THEN 1 ELSE 0 END
        FROM staging.Vulnerabilities v
        INNER JOIN dw.DimAsset da ON (v.HostName = da.HostName OR v.IPAddress = da.IPAddress) AND da.IsCurrent = 1
        INNER JOIN dw.DimVulnerability dv ON ISNULL(v.CVEID, 'CVE-UNKNOWN') = dv.CVEID
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.FactVulnerabilityAssessment f
            WHERE f.VulnerabilityID = v.VulnerabilityID
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Vulnerability Scanner',
            @SourceTable = 'staging.Vulnerabilities',
            @TargetTable = 'dw.FactVulnerabilityAssessment',
            @TransformationRule = 'Insert vulnerability assessments with asset and vulnerability lookups',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'FactVulnerabilityAssessment loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load Security Incident Fact
CREATE OR ALTER PROCEDURE dw.sp_LoadFactSecurityIncident
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    
    BEGIN TRANSACTION;
    
    TRY
        -- Insert new security incidents
        INSERT INTO dw.FactSecurityIncident (
            IncidentID, IncidentNumber, CreatedDateKey, DetectedDateKey,
            ResolvedDateKey, ClosedDateKey, AssignedUserKey, ReportedUserKey,
            SourceSystem, IncidentType, Severity, Priority, Status,
            IncidentCount, IsEscalated, IsCompliance
        )
        SELECT 
            si.IncidentID,
            si.IncidentNumber,
            CAST(FORMAT(si.CreatedDate, 'yyyyMMdd') AS INT) as CreatedDateKey,
            CAST(FORMAT(si.DetectedDate, 'yyyyMMdd') AS INT) as DetectedDateKey,
            CAST(FORMAT(si.ResolvedDate, 'yyyyMMdd') AS INT) as ResolvedDateKey,
            CAST(FORMAT(si.ClosedDate, 'yyyyMMdd') AS INT) as ClosedDateKey,
            dua.UserKey as AssignedUserKey,
            dur.UserKey as ReportedUserKey,
            si.SourceSystem,
            si.IncidentType,
            si.Severity,
            si.Priority,
            si.Status,
            1 as IncidentCount,
            CASE WHEN si.Priority = 'Critical' OR si.Priority = 'High' THEN 1 ELSE 0 END,
            CASE WHEN si.IncidentType LIKE '%Compliance%' OR si.IncidentType LIKE '%Regulatory%' THEN 1 ELSE 0 END
        FROM staging.SecurityIncidents si
        LEFT JOIN dw.DimUser dua ON si.AssignedTo = dua.UserName AND dua.IsCurrent = 1
        LEFT JOIN dw.DimUser dur ON si.ReportedBy = dur.UserName AND dur.IsCurrent = 1
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.FactSecurityIncident f
            WHERE f.IncidentID = si.IncidentID
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Incident Management',
            @SourceTable = 'staging.SecurityIncidents',
            @TargetTable = 'dw.FactSecurityIncident',
            @TransformationRule = 'Insert security incidents with user lookups and calculated metrics',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'FactSecurityIncident loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load User Activity Fact
CREATE OR ALTER PROCEDURE dw.sp_LoadFactUserActivity
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    
    BEGIN TRANSACTION;
    
    TRY
        -- Insert new user activities
        INSERT INTO dw.FactUserActivity (
            ActivityID, DateKey, TimeKey, UserKey, AssetKey, SourceGeographyKey,
            SourceSystem, ActivityType, Application, Action, Result, RiskScore,
            SessionID, ActivityCount, IsSuccessful, IsAnomalous, IsPrivileged
        )
        SELECT 
            ua.ActivityID,
            CAST(FORMAT(ua.Timestamp, 'yyyyMMdd') AS INT) as DateKey,
            CAST(FORMAT(ua.Timestamp, 'HHmmss') AS INT) as TimeKey,
            du.UserKey,
            da.AssetKey,
            dg.GeographyKey,
            ua.SourceSystem,
            ua.ActivityType,
            ua.Application,
            ua.Action,
            ua.Result,
            ISNULL(ua.RiskScore, 0),
            ua.SessionID,
            1 as ActivityCount,
            CASE WHEN ua.Result = 'Success' OR ua.Result = 'Allowed' THEN 1 ELSE 0 END,
            CASE WHEN ua.RiskScore > 70 THEN 1 ELSE 0 END,
            CASE WHEN ua.ActivityType LIKE '%Admin%' OR ua.Action LIKE '%Privilege%' THEN 1 ELSE 0 END
        FROM staging.UserActivities ua
        INNER JOIN dw.DimUser du ON ua.UserName = du.UserName 
            AND ISNULL(ua.UserDomain, '') = ISNULL(du.UserDomain, '') 
            AND du.IsCurrent = 1
        LEFT JOIN dw.DimAsset da ON ua.HostName = da.HostName AND da.IsCurrent = 1
        LEFT JOIN dw.DimGeography dg ON ua.SourceIP = dg.IPAddress
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.FactUserActivity f
            WHERE f.ActivityID = ua.ActivityID
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'User Activity Monitoring',
            @SourceTable = 'staging.UserActivities',
            @TargetTable = 'dw.FactUserActivity',
            @TransformationRule = 'Insert user activities with risk scoring and anomaly detection',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'FactUserActivity loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- Load Threat Match Fact
CREATE OR ALTER PROCEDURE dw.sp_LoadFactThreatMatch
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @RecordsProcessed BIGINT = 0;
    
    BEGIN TRANSACTION;
    
    TRY
        -- Create threat matches from security events
        INSERT INTO dw.FactThreatMatch (
            MatchID, DateKey, TimeKey, ThreatKey, AssetKey, UserKey,
            GeographyKey, SourceSystem, MatchType, MatchValue, Confidence,
            Action, MatchCount, IsBlocked, IsInvestigated
        )
        SELECT 
            'TM-' + se.EventID + '-' + CAST(dt.ThreatKey AS NVARCHAR(10)) as MatchID,
            CAST(FORMAT(se.EventTime, 'yyyyMMdd') AS INT) as DateKey,
            CAST(FORMAT(se.EventTime, 'HHmmss') AS INT) as TimeKey,
            dt.ThreatKey,
            da.AssetKey,
            du.UserKey,
            dg.GeographyKey,
            se.SourceSystem,
            dt.IOCType as MatchType,
            dt.IOCValue as MatchValue,
            dt.Confidence,
            CASE 
                WHEN se.EventDescription LIKE '%blocked%' THEN 'Blocked'
                WHEN se.EventDescription LIKE '%allowed%' THEN 'Allowed'
                ELSE 'Monitored'
            END as Action,
            1 as MatchCount,
            CASE WHEN se.EventDescription LIKE '%blocked%' OR se.EventDescription LIKE '%denied%' THEN 1 ELSE 0 END,
            0 as IsInvestigated
        FROM staging.SecurityEvents se
        INNER JOIN dw.DimThreatIntelligence dt ON (
            se.SourceIP = dt.IOCValue OR 
            se.DestinationIP = dt.IOCValue OR
            se.ProcessName = dt.IOCValue
        ) AND dt.IsCurrent = 1
        LEFT JOIN dw.DimAsset da ON se.HostName = da.HostName AND da.IsCurrent = 1
        LEFT JOIN dw.DimUser du ON se.UserName = du.UserName AND du.IsCurrent = 1
        LEFT JOIN dw.DimGeography dg ON se.SourceIP = dg.IPAddress
        WHERE NOT EXISTS (
            SELECT 1 FROM dw.FactThreatMatch f
            WHERE f.MatchID = 'TM-' + se.EventID + '-' + CAST(dt.ThreatKey AS NVARCHAR(10))
        );
        
        SET @RecordsProcessed = @@ROWCOUNT;
        
        -- Log data lineage
        EXEC audit.sp_LogDataLineage 
            @SourceSystem = 'Threat Intelligence Correlation',
            @SourceTable = 'staging.SecurityEvents + dw.DimThreatIntelligence',
            @TargetTable = 'dw.FactThreatMatch',
            @TransformationRule = 'Correlate security events with threat intelligence IOCs',
            @ExecutionID = @ExecutionID;
        
        COMMIT TRANSACTION;
        
        PRINT 'FactThreatMatch loaded successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
        
    END TRY
    BEGIN CATCH
        ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END
GO

-- =====================================================
-- Date and Time Dimension Population
-- =====================================================

-- Populate Date Dimension
CREATE OR ALTER PROCEDURE dw.sp_PopulateDateDimension
    @StartDate DATE = '2020-01-01',
    @EndDate DATE = '2030-12-31'
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @CurrentDate DATE = @StartDate;
    DECLARE @RecordsProcessed BIGINT = 0;
    
    -- Clear existing data in range
    DELETE FROM dw.DimDate 
    WHERE Date >= @StartDate AND Date <= @EndDate;
    
    WHILE @CurrentDate <= @EndDate
    BEGIN
        INSERT INTO dw.DimDate (
            DateKey, Date, Year, Quarter, Month, MonthName, Day,
            DayOfWeek, DayName, WeekOfYear, IsWeekend, FiscalYear,
            FiscalQuarter, FiscalMonth
        )
        VALUES (
            CAST(FORMAT(@CurrentDate, 'yyyyMMdd') AS INT),
            @CurrentDate,
            YEAR(@CurrentDate),
            DATEPART(QUARTER, @CurrentDate),
            MONTH(@CurrentDate),
            DATENAME(MONTH, @CurrentDate),
            DAY(@CurrentDate),
            DATEPART(WEEKDAY, @CurrentDate),
            DATENAME(WEEKDAY, @CurrentDate),
            DATEPART(WEEK, @CurrentDate),
            CASE WHEN DATEPART(WEEKDAY, @CurrentDate) IN (1, 7) THEN 1 ELSE 0 END,
            CASE WHEN MONTH(@CurrentDate) >= 1 THEN YEAR(@CurrentDate) ELSE YEAR(@CurrentDate) - 1 END,
            CASE WHEN MONTH(@CurrentDate) >= 1 THEN DATEPART(QUARTER, @CurrentDate) 
                 ELSE DATEPART(QUARTER, DATEADD(MONTH, 12, @CurrentDate)) END,
            CASE WHEN MONTH(@CurrentDate) >= 1 THEN MONTH(@CurrentDate) 
                 ELSE MONTH(@CurrentDate) + 12 END
        );
        
        SET @CurrentDate = DATEADD(DAY, 1, @CurrentDate);
        SET @RecordsProcessed = @RecordsProcessed + 1;
    END
    
    PRINT 'Date dimension populated successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
END
GO

-- Populate Time Dimension
CREATE OR ALTER PROCEDURE dw.sp_PopulateTimeDimension
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @Hour INT = 0;
    DECLARE @Minute INT = 0;
    DECLARE @Second INT = 0;
    DECLARE @RecordsProcessed BIGINT = 0;
    
    -- Clear existing data
    TRUNCATE TABLE dw.DimTime;
    
    WHILE @Hour < 24
    BEGIN
        SET @Minute = 0;
        WHILE @Minute < 60
        BEGIN
            SET @Second = 0;
            WHILE @Second < 60
            BEGIN
                DECLARE @Time TIME(0) = CAST(
                    RIGHT('0' + CAST(@Hour AS VARCHAR(2)), 2) + ':' +
                    RIGHT('0' + CAST(@Minute AS VARCHAR(2)), 2) + ':' +
                    RIGHT('0' + CAST(@Second AS VARCHAR(2)), 2) AS TIME(0)
                );
                
                INSERT INTO dw.DimTime (
                    TimeKey, Time, Hour, Minute, Second, HourName, DayPeriod, BusinessHours
                )
                VALUES (
                    @Hour * 10000 + @Minute * 100 + @Second,
                    @Time,
                    @Hour,
                    @Minute,
                    @Second,
                    CASE 
                        WHEN @Hour = 0 THEN '12 AM'
                        WHEN @Hour < 12 THEN CAST(@Hour AS VARCHAR(2)) + ' AM'
                        WHEN @Hour = 12 THEN '12 PM'
                        ELSE CAST(@Hour - 12 AS VARCHAR(2)) + ' PM'
                    END,
                    CASE WHEN @Hour < 12 THEN 'AM' ELSE 'PM' END,
                    CASE WHEN @Hour >= 8 AND @Hour < 18 THEN 1 ELSE 0 END
                );
                
                SET @RecordsProcessed = @RecordsProcessed + 1;
                SET @Second = @Second + 1;
            END
            SET @Minute = @Minute + 1;
        END
        SET @Hour = @Hour + 1;
    END
    
    PRINT 'Time dimension populated successfully. Records processed: ' + CAST(@RecordsProcessed AS NVARCHAR(20));
END
GO

-- =====================================================
-- Master ETL Orchestration Procedure
-- =====================================================

-- Master Security ETL Process
CREATE OR ALTER PROCEDURE dw.sp_MasterSecurityETLProcess
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @ExecutionID BIGINT;
    DECLARE @ErrorMessage NVARCHAR(MAX);
    DECLARE @TotalRecords BIGINT = 0;
    
    -- Start master execution
    EXEC control.sp_StartPackageExecution 
        @PackageName = 'Master Security ETL Process',
        @ExecutionID = @ExecutionID OUTPUT;
    
    BEGIN TRY
        PRINT 'Starting Cybersecurity Intelligence ETL Process...';
        
        -- Step 1: Load Dimensions
        PRINT 'Loading dimension tables...';
        EXEC dw.sp_LoadDimAsset @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadDimUser @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadDimThreatIntelligence @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadDimVulnerability @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadDimGeography @ExecutionID = @ExecutionID;
        
        -- Step 2: Load Facts
        PRINT 'Loading fact tables...';
        EXEC dw.sp_LoadFactSecurityEvent @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactNetworkTraffic @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactVulnerabilityAssessment @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactSecurityIncident @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactUserActivity @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactThreatMatch @ExecutionID = @ExecutionID;
        
        -- Step 3: Update processing status
        PRINT 'Updating processing status...';
        UPDATE control.EventProcessingStatus
        SET LastProcessedTime = GETDATE(),
            ProcessingStatus = 'Completed',
            UpdatedDate = GETDATE()
        WHERE ProcessingStatus = 'Active';
        
        -- Complete execution successfully
        EXEC control.sp_EndPackageExecution 
            @ExecutionID = @ExecutionID,
            @Status = 'Success',
            @RecordsProcessed = @TotalRecords;
        
        PRINT 'Cybersecurity Intelligence ETL Process completed successfully.';
        
    END TRY
    BEGIN CATCH
        SET @ErrorMessage = ERROR_MESSAGE();
        
        -- Log error
        EXEC control.sp_EndPackageExecution 
            @ExecutionID = @ExecutionID,
            @Status = 'Failed',
            @RecordsProcessed = 0,
            @ErrorMessage = @ErrorMessage;
        
        PRINT 'Security ETL Process failed: ' + @ErrorMessage;
        THROW;
    END CATCH
END
GO

-- =====================================================
-- Security Analytics and KPI Procedures
-- =====================================================

-- Calculate Security KPIs
CREATE OR ALTER PROCEDURE dw.sp_CalculateSecurityKPIs
    @DateFrom DATE = NULL,
    @DateTo DATE = NULL
AS
BEGIN
    SET NOCOUNT ON;
    
    -- Default to last 30 days if no dates provided
    IF @DateFrom IS NULL SET @DateFrom = DATEADD(DAY, -30, CAST(GETDATE() AS DATE));
    IF @DateTo IS NULL SET @DateTo = CAST(GETDATE() AS DATE);
    
    DECLARE @DateFromKey INT = CAST(FORMAT(@DateFrom, 'yyyyMMdd') AS INT);
    DECLARE @DateToKey INT = CAST(FORMAT(@DateTo, 'yyyyMMdd') AS INT);
    
    PRINT 'Calculating Security KPIs for period: ' + CAST(@DateFrom AS NVARCHAR(10)) + ' to ' + CAST(@DateTo AS NVARCHAR(10));
    
    -- Security Events Summary
    SELECT 
        'Security Events' as KPICategory,
        COUNT(*) as TotalEvents,
        COUNT(CASE WHEN Severity = 'Critical' THEN 1 END) as CriticalEvents,
        COUNT(CASE WHEN Severity = 'High' THEN 1 END) as HighEvents,
        COUNT(CASE WHEN IsBlocked = 1 THEN 1 END) as BlockedEvents,
        COUNT(CASE WHEN ThreatKey IS NOT NULL THEN 1 END) as ThreatMatches
    FROM dw.FactSecurityEvent
    WHERE DateKey BETWEEN @DateFromKey AND @DateToKey;
    
    -- Vulnerability Summary
    SELECT 
        'Vulnerabilities' as KPICategory,
        COUNT(*) as TotalVulnerabilities,
        COUNT(CASE WHEN IsExploitable = 1 THEN 1 END) as ExploitableVulns,
        COUNT(CASE WHEN IsPatched = 1 THEN 1 END) as PatchedVulns,
        AVG(DaysOpen) as AvgDaysOpen
    FROM dw.FactVulnerabilityAssessment
    WHERE ScanDateKey BETWEEN @DateFromKey AND @DateToKey;
    
    -- Incident Response Metrics
    SELECT 
        'Incident Response' as KPICategory,
        COUNT(*) as TotalIncidents,
        COUNT(CASE WHEN Severity = 'Critical' THEN 1 END) as CriticalIncidents,
        AVG(TimeToDetection) as AvgTimeToDetection,
        AVG(TimeToResolution) as AvgTimeToResolution,
        COUNT(CASE WHEN Status = 'Closed' THEN 1 END) as ResolvedIncidents
    FROM dw.FactSecurityIncident
    WHERE CreatedDateKey BETWEEN @DateFromKey AND @DateToKey;
    
    -- User Activity Risk
    SELECT 
        'User Activity' as KPICategory,
        COUNT(*) as TotalActivities,
        COUNT(CASE WHEN IsAnomalous = 1 THEN 1 END) as AnomalousActivities,
        COUNT(CASE WHEN IsPrivileged = 1 THEN 1 END) as PrivilegedActivities,
        AVG(RiskScore) as AvgRiskScore
    FROM dw.FactUserActivity
    WHERE DateKey BETWEEN @DateFromKey AND @DateToKey;
    
    PRINT 'Security KPIs calculated successfully.';
END
GO

-- =====================================================
-- Utility and Maintenance Procedures
-- =====================================================

-- Truncate Staging Tables
CREATE OR ALTER PROCEDURE staging.sp_TruncateStagingTables
AS
BEGIN
    SET NOCOUNT ON;
    
    TRUNCATE TABLE staging.SecurityEvents;
    TRUNCATE TABLE staging.NetworkTraffic;
    TRUNCATE TABLE staging.Vulnerabilities;
    TRUNCATE TABLE staging.ThreatIntelligence;
    TRUNCATE TABLE staging.SecurityIncidents;
    TRUNCATE TABLE staging.UserActivities;
    TRUNCATE TABLE staging.Assets;
    
    PRINT 'All staging tables truncated successfully.';
END
GO

-- Data Quality Check for Security Data
CREATE OR ALTER PROCEDURE control.sp_SecurityDataQualityCheck
    @ExecutionID BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    
    DECLARE @IssueCount INT = 0;
    DECLARE @Message NVARCHAR(MAX) = '';
    
    -- Check for missing event IDs
    SELECT @IssueCount = COUNT(*) FROM staging.SecurityEvents WHERE EventID IS NULL OR EventID = '';
    IF @IssueCount > 0
    BEGIN
        SET @Message = @Message + 'Missing security event IDs: ' + CAST(@IssueCount AS NVARCHAR(10)) + '; ';
    END
    
    -- Check for invalid IP addresses
    SELECT @IssueCount = COUNT(*) FROM staging.SecurityEvents 
    WHERE (SourceIP IS NOT NULL AND SourceIP NOT LIKE '%.%.%.%') 
       OR (DestinationIP IS NOT NULL AND DestinationIP NOT LIKE '%.%.%.%');
    IF @IssueCount > 0
    BEGIN
        SET @Message = @Message + 'Invalid IP addresses: ' + CAST(@IssueCount AS NVARCHAR(10)) + '; ';
    END
    
    -- Check for future event timestamps
    SELECT @IssueCount = COUNT(*) FROM staging.SecurityEvents WHERE EventTime > GETDATE();
    IF @IssueCount > 0
    BEGIN
        SET @Message = @Message + 'Future event timestamps: ' + CAST(@IssueCount AS NVARCHAR(10)) + '; ';
    END
    
    -- Check for invalid CVSS scores
    SELECT @IssueCount = COUNT(*) FROM staging.Vulnerabilities WHERE CVSSScore < 0 OR CVSSScore > 10;
    IF @IssueCount > 0
    BEGIN
        SET @Message = @Message + 'Invalid CVSS scores: ' + CAST(@IssueCount AS NVARCHAR(10)) + '; ';
    END
    
    -- Check for expired threat intelligence
    SELECT @IssueCount = COUNT(*) FROM staging.ThreatIntelligence 
    WHERE ExpirationDate IS NOT NULL AND ExpirationDate < GETDATE() AND IsActive = 1;
    IF @IssueCount > 0
    BEGIN
        SET @Message = @Message + 'Expired active threat intelligence: ' + CAST(@IssueCount AS NVARCHAR(10)) + '; ';
    END
    
    IF @Message != ''
    BEGIN
        PRINT 'Security data quality issues found: ' + @Message;
        -- Log issues but don't fail the process
    END
    ELSE
    BEGIN
        PRINT 'Security data quality check passed - no issues found.';
    END
END
GO

PRINT 'Cybersecurity Intelligence stored procedures created successfully!';