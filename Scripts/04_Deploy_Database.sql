-- =============================================
-- Cybersecurity Intelligence Platform - Deployment Script
-- Version: 1.0
-- Created: 2026-01-30
-- Description: Complete deployment script for Cybersecurity Intelligence Platform
-- =============================================

SET NOCOUNT ON;
GO

PRINT '========================================';
PRINT 'Cybersecurity Intelligence Platform Deployment';
PRINT 'Version: 1.0';
PRINT 'Started: ' + CONVERT(VARCHAR(20), GETDATE(), 120);
PRINT '========================================';
PRINT '';

-- Check SQL Server version and security features
DECLARE @SQLVersion NVARCHAR(128) = @@VERSION;
PRINT 'SQL Server Version: ' + @SQLVersion;

-- Check if TDE is available
IF EXISTS (SELECT * FROM sys.dm_server_services WHERE servicename LIKE 'SQL Server%' AND service_account NOT LIKE 'NT SERVICE%')
BEGIN
    PRINT 'Enterprise features available for enhanced security.';
END
PRINT '';

-- Step 1: Create Database Schema
PRINT 'Step 1: Creating cybersecurity database schema...';
BEGIN TRY
    :r "01_Create_Database_Schema.sql"
    PRINT 'Cybersecurity database schema created successfully.';
END TRY
BEGIN CATCH
    PRINT 'Error creating database schema: ' + ERROR_MESSAGE();
    THROW;
END CATCH
PRINT '';

-- Step 2: Create Stored Procedures
PRINT 'Step 2: Creating security-focused stored procedures...';
BEGIN TRY
    :r "02_Create_Stored_Procedures.sql"
    PRINT 'Security stored procedures created successfully.';
END TRY
BEGIN CATCH
    PRINT 'Error creating stored procedures: ' + ERROR_MESSAGE();
    THROW;
END CATCH
PRINT '';

-- Step 3: Generate Sample Security Data (Optional)
PRINT 'Step 3: Generating sample security data...';
DECLARE @GenerateSampleData BIT = 1; -- Set to 0 to skip sample data generation

IF @GenerateSampleData = 1
BEGIN
    BEGIN TRY
        :r "03_Generate_Sample_Data.sql"
        PRINT 'Sample security data generated successfully.';
    END TRY
    BEGIN CATCH
        PRINT 'Error generating sample data: ' + ERROR_MESSAGE();
        PRINT 'Continuing with deployment...';
    END CATCH
END
ELSE
BEGIN
    PRINT 'Sample data generation skipped.';
END
PRINT '';

-- Step 4: Load Initial Security Dimensions (if sample data was generated)
IF @GenerateSampleData = 1
BEGIN
    PRINT 'Step 4: Loading initial security dimension data...';
    BEGIN TRY
        DECLARE @ExecutionID BIGINT;
        
        -- Start ETL execution
        EXEC control.sp_StartPackageExecution 
            @PackageName = 'Initial Security Data Load',
            @ExecutionID = @ExecutionID OUTPUT;
        
        -- Load dimensions
        EXEC dw.sp_LoadDimAsset @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadDimUser @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadDimThreatIntelligence @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadDimVulnerability @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadDimGeography @ExecutionID = @ExecutionID;
        
        -- Load facts
        EXEC dw.sp_LoadFactSecurityEvent @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactNetworkTraffic @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactVulnerabilityAssessment @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactSecurityIncident @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactUserActivity @ExecutionID = @ExecutionID;
        EXEC dw.sp_LoadFactThreatMatch @ExecutionID = @ExecutionID;
        
        -- Complete execution
        EXEC control.sp_EndPackageExecution 
            @ExecutionID = @ExecutionID,
            @Status = 'Success',
            @RecordsProcessed = 0;
        
        PRINT 'Initial security dimension data loaded successfully.';
    END TRY
    BEGIN CATCH
        PRINT 'Error loading initial data: ' + ERROR_MESSAGE();
        
        -- Log error
        IF @ExecutionID IS NOT NULL
        BEGIN
            EXEC control.sp_EndPackageExecution 
                @ExecutionID = @ExecutionID,
                @Status = 'Failed',
                @RecordsProcessed = 0,
                @ErrorMessage = ERROR_MESSAGE();
        END
        
        PRINT 'Continuing with deployment...';
    END CATCH
    PRINT '';
END

-- Step 5: Create Security-Specific Database Roles and Users
PRINT 'Step 5: Creating cybersecurity database security...';
BEGIN TRY
    -- Create security-specific roles
    IF NOT EXISTS (SELECT * FROM sys.database_principals WHERE name = 'Security_Analyst' AND type = 'R')
    BEGIN
        CREATE ROLE Security_Analyst;
        PRINT 'Security_Analyst role created.';
    END
    
    IF NOT EXISTS (SELECT * FROM sys.database_principals WHERE name = 'Threat_Hunter' AND type = 'R')
    BEGIN
        CREATE ROLE Threat_Hunter;
        PRINT 'Threat_Hunter role created.';
    END
    
    IF NOT EXISTS (SELECT * FROM sys.database_principals WHERE name = 'SOC_Operator' AND type = 'R')
    BEGIN
        CREATE ROLE SOC_Operator;
        PRINT 'SOC_Operator role created.';
    END
    
    IF NOT EXISTS (SELECT * FROM sys.database_principals WHERE name = 'Security_ETL' AND type = 'R')
    BEGIN
        CREATE ROLE Security_ETL;
        PRINT 'Security_ETL role created.';
    END
    
    IF NOT EXISTS (SELECT * FROM sys.database_principals WHERE name = 'Compliance_Auditor' AND type = 'R')
    BEGIN
        CREATE ROLE Compliance_Auditor;
        PRINT 'Compliance_Auditor role created.';
    END
    
    -- Grant permissions to Security_ETL (for SSIS packages)
    GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::staging TO Security_ETL;
    GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::dw TO Security_ETL;
    GRANT SELECT, INSERT, UPDATE ON SCHEMA::control TO Security_ETL;
    GRANT SELECT, INSERT ON SCHEMA::audit TO Security_ETL;
    GRANT SELECT, INSERT, UPDATE ON SCHEMA::threat TO Security_ETL;
    GRANT EXECUTE ON SCHEMA::dw TO Security_ETL;
    GRANT EXECUTE ON SCHEMA::control TO Security_ETL;
    GRANT EXECUTE ON SCHEMA::audit TO Security_ETL;
    GRANT EXECUTE ON SCHEMA::staging TO Security_ETL;
    
    -- Grant permissions to Security_Analyst
    GRANT SELECT ON SCHEMA::dw TO Security_Analyst;
    GRANT SELECT ON SCHEMA::threat TO Security_Analyst;
    GRANT SELECT ON SCHEMA::control TO Security_Analyst;
    GRANT EXECUTE ON dw.sp_CalculateSecurityKPIs TO Security_Analyst;
    
    -- Grant permissions to Threat_Hunter (broader access for hunting)
    GRANT SELECT ON SCHEMA::dw TO Threat_Hunter;
    GRANT SELECT ON SCHEMA::threat TO Threat_Hunter;
    GRANT SELECT ON SCHEMA::staging TO Threat_Hunter;
    GRANT SELECT ON SCHEMA::audit TO Threat_Hunter;
    GRANT EXECUTE ON dw.sp_CalculateSecurityKPIs TO Threat_Hunter;
    
    -- Grant permissions to SOC_Operator (operational access)
    GRANT SELECT ON SCHEMA::dw TO SOC_Operator;
    GRANT SELECT ON SCHEMA::control TO SOC_Operator;
    GRANT UPDATE ON dw.FactSecurityEvent TO SOC_Operator; -- For updating investigation status
    GRANT UPDATE ON dw.FactThreatMatch TO SOC_Operator;
    
    -- Grant permissions to Compliance_Auditor (read-only compliance access)
    GRANT SELECT ON SCHEMA::dw TO Compliance_Auditor;
    GRANT SELECT ON SCHEMA::compliance TO Compliance_Auditor;
    GRANT SELECT ON SCHEMA::audit TO Compliance_Auditor;
    
    PRINT 'Cybersecurity database security configured successfully.';
END TRY
BEGIN CATCH
    PRINT 'Error configuring database security: ' + ERROR_MESSAGE();
    PRINT 'Continuing with deployment...';
END CATCH
PRINT '';

-- Step 6: Create Security-Specific Maintenance Procedures
PRINT 'Step 6: Creating security maintenance procedures...';
BEGIN TRY
    -- Create threat intelligence cleanup procedure
    IF NOT EXISTS (SELECT * FROM sys.objects WHERE name = 'sp_ThreatIntelligenceCleanup' AND schema_id = SCHEMA_ID('threat'))
    BEGIN
        EXEC('
        CREATE PROCEDURE threat.sp_ThreatIntelligenceCleanup
        AS
        BEGIN
            SET NOCOUNT ON;
            
            DECLARE @CleanupDate DATETIME2 = GETDATE();
            
            -- Expire old threat intelligence
            UPDATE dw.DimThreatIntelligence
            SET IsCurrent = 0,
                ExpiryDate = @CleanupDate
            WHERE ExpirationDate < @CleanupDate
              AND IsCurrent = 1;
            
            -- Clean up old staging threat intelligence
            DELETE FROM staging.ThreatIntelligence
            WHERE LoadDate < DATEADD(DAY, -7, @CleanupDate);
            
            PRINT ''Threat intelligence cleanup completed.'';
        END
        ');
        PRINT 'Threat intelligence cleanup procedure created.';
    END
    
    -- Create security event archival procedure
    IF NOT EXISTS (SELECT * FROM sys.objects WHERE name = 'sp_SecurityEventArchival' AND schema_id = SCHEMA_ID('control'))
    BEGIN
        EXEC('
        CREATE PROCEDURE control.sp_SecurityEventArchival
            @ArchiveDays INT = 90
        AS
        BEGIN
            SET NOCOUNT ON;
            
            DECLARE @ArchiveDate DATETIME2 = DATEADD(DAY, -@ArchiveDays, GETDATE());
            DECLARE @ArchiveDateKey INT = CAST(FORMAT(@ArchiveDate, ''yyyyMMdd'') AS INT);
            
            -- Archive old security events to separate table (if exists)
            IF OBJECT_ID(''dw.FactSecurityEvent_Archive'') IS NOT NULL
            BEGIN
                INSERT INTO dw.FactSecurityEvent_Archive
                SELECT * FROM dw.FactSecurityEvent
                WHERE DateKey < @ArchiveDateKey;
                
                DELETE FROM dw.FactSecurityEvent
                WHERE DateKey < @ArchiveDateKey;
            END
            
            -- Clean up old staging security events
            DELETE FROM staging.SecurityEvents
            WHERE LoadDate < @ArchiveDate;
            
            PRINT ''Security event archival completed for events older than '' + CAST(@ArchiveDays AS NVARCHAR(10)) + '' days.'';
        END
        ');
        PRINT 'Security event archival procedure created.';
    END
    
    -- Create security KPI refresh procedure
    IF NOT EXISTS (SELECT * FROM sys.objects WHERE name = 'sp_RefreshSecurityKPIs' AND schema_id = SCHEMA_ID('control'))
    BEGIN
        EXEC('
        CREATE PROCEDURE control.sp_RefreshSecurityKPIs
        AS
        BEGIN
            SET NOCOUNT ON;
            
            -- Calculate security KPIs for the last 30 days
            EXEC dw.sp_CalculateSecurityKPIs;
            
            -- Update processing status
            UPDATE control.EventProcessingStatus
            SET LastProcessedTime = GETDATE(),
                ProcessingStatus = ''KPI Refresh Completed'',
                UpdatedDate = GETDATE()
            WHERE SourceSystem = ''KPI Calculator'';
            
            PRINT ''Security KPI refresh completed.'';
        END
        ');
        PRINT 'Security KPI refresh procedure created.';
    END
    
    PRINT 'Security maintenance procedures created successfully.';
END TRY
BEGIN CATCH
    PRINT 'Error creating maintenance procedures: ' + ERROR_MESSAGE();
    PRINT 'Continuing with deployment...';
END CATCH
PRINT '';

-- Step 7: Initialize Security Configuration
PRINT 'Step 7: Initializing security configuration...';
BEGIN TRY
    -- Insert security-specific configuration
    INSERT INTO control.Configuration (ConfigKey, ConfigValue, Description) VALUES
    ('ThreatIntelligenceRetentionDays', '365', 'Days to retain threat intelligence data'),
    ('SecurityEventRetentionDays', '90', 'Days to retain raw security events in staging'),
    ('HighSeverityAlertThreshold', '80', 'Threat score threshold for high severity alerts'),
    ('CriticalSeverityAlertThreshold', '90', 'Threat score threshold for critical severity alerts'),
    ('MaxConcurrentThreatFeeds', '10', 'Maximum concurrent threat intelligence feed processing'),
    ('EnableRealTimeCorrelation', '1', 'Enable real-time threat intelligence correlation'),
    ('VulnerabilityRiskThreshold', '7.0', 'CVSS score threshold for high-risk vulnerabilities'),
    ('IncidentAutoEscalationHours', '4', 'Hours before auto-escalating unassigned critical incidents');
    
    -- Initialize event processing status for key systems
    INSERT INTO control.EventProcessingStatus (SourceSystem, LastProcessedTime, EventsProcessed, ProcessingStatus) VALUES
    ('SIEM', DATEADD(HOUR, -1, GETDATE()), 0, 'Initialized'),
    ('Threat Intelligence', DATEADD(HOUR, -4, GETDATE()), 0, 'Initialized'),
    ('Vulnerability Scanner', DATEADD(DAY, -1, GETDATE()), 0, 'Initialized'),
    ('Network Security', DATEADD(HOUR, -1, GETDATE()), 0, 'Initialized'),
    ('Endpoint Security', DATEADD(HOUR, -1, GETDATE()), 0, 'Initialized');
    
    PRINT 'Security configuration initialized successfully.';
END TRY
BEGIN CATCH
    PRINT 'Error initializing security configuration: ' + ERROR_MESSAGE();
    PRINT 'Continuing with deployment...';
END CATCH
PRINT '';

-- Step 8: Validate Security Deployment
PRINT 'Step 8: Validating cybersecurity deployment...';
BEGIN TRY
    DECLARE @ValidationErrors INT = 0;
    DECLARE @ValidationMessage NVARCHAR(MAX) = '';
    
    -- Check if all security schemas exist
    IF NOT EXISTS (SELECT * FROM sys.schemas WHERE name = 'threat')
    BEGIN
        SET @ValidationErrors = @ValidationErrors + 1;
        SET @ValidationMessage = @ValidationMessage + 'Missing schema: threat; ';
    END
    
    IF NOT EXISTS (SELECT * FROM sys.schemas WHERE name = 'compliance')
    BEGIN
        SET @ValidationErrors = @ValidationErrors + 1;
        SET @ValidationMessage = @ValidationMessage + 'Missing schema: compliance; ';
    END
    
    -- Check if key security tables exist
    IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'DimThreatIntelligence' AND schema_id = SCHEMA_ID('dw'))
    BEGIN
        SET @ValidationErrors = @ValidationErrors + 1;
        SET @ValidationMessage = @ValidationMessage + 'Missing table: dw.DimThreatIntelligence; ';
    END
    
    IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'FactSecurityEvent' AND schema_id = SCHEMA_ID('dw'))
    BEGIN
        SET @ValidationErrors = @ValidationErrors + 1;
        SET @ValidationMessage = @ValidationMessage + 'Missing table: dw.FactSecurityEvent; ';
    END
    
    IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'FactThreatMatch' AND schema_id = SCHEMA_ID('dw'))
    BEGIN
        SET @ValidationErrors = @ValidationErrors + 1;
        SET @ValidationMessage = @ValidationMessage + 'Missing table: dw.FactThreatMatch; ';
    END
    
    -- Check if key security procedures exist
    IF NOT EXISTS (SELECT * FROM sys.procedures WHERE name = 'sp_MasterSecurityETLProcess' AND schema_id = SCHEMA_ID('dw'))
    BEGIN
        SET @ValidationErrors = @ValidationErrors + 1;
        SET @ValidationMessage = @ValidationMessage + 'Missing procedure: dw.sp_MasterSecurityETLProcess; ';
    END
    
    IF NOT EXISTS (SELECT * FROM sys.procedures WHERE name = 'sp_LoadFactThreatMatch' AND schema_id = SCHEMA_ID('dw'))
    BEGIN
        SET @ValidationErrors = @ValidationErrors + 1;
        SET @ValidationMessage = @ValidationMessage + 'Missing procedure: dw.sp_LoadFactThreatMatch; ';
    END
    
    -- Check if security roles exist
    IF NOT EXISTS (SELECT * FROM sys.database_principals WHERE name = 'Security_Analyst' AND type = 'R')
    BEGIN
        SET @ValidationErrors = @ValidationErrors + 1;
        SET @ValidationMessage = @ValidationMessage + 'Missing role: Security_Analyst; ';
    END
    
    -- Report validation results
    IF @ValidationErrors = 0
    BEGIN
        PRINT 'Cybersecurity deployment validation PASSED - All components deployed successfully.';
    END
    ELSE
    BEGIN
        PRINT 'Cybersecurity deployment validation FAILED - ' + CAST(@ValidationErrors AS NVARCHAR(10)) + ' errors found:';
        PRINT @ValidationMessage;
    END
    
END TRY
BEGIN CATCH
    PRINT 'Error during deployment validation: ' + ERROR_MESSAGE();
END CATCH
PRINT '';

-- Step 9: Display Security Deployment Summary
PRINT 'Step 9: Cybersecurity Deployment Summary';
PRINT '=========================================';

-- Count security objects created
DECLARE @SecurityTableCount INT, @SecurityProcCount INT, @SecurityIndexCount INT, @SecurityRoleCount INT;

SELECT @SecurityTableCount = COUNT(*) 
FROM sys.tables t
INNER JOIN sys.schemas s ON t.schema_id = s.schema_id
WHERE s.name IN ('staging', 'dw', 'control', 'audit', 'threat', 'compliance');

SELECT @SecurityProcCount = COUNT(*) 
FROM sys.procedures p
INNER JOIN sys.schemas s ON p.schema_id = s.schema_id
WHERE s.name IN ('staging', 'dw', 'control', 'audit', 'threat', 'compliance');

SELECT @SecurityIndexCount = COUNT(*) 
FROM sys.indexes i
INNER JOIN sys.tables t ON i.object_id = t.object_id
INNER JOIN sys.schemas s ON t.schema_id = s.schema_id
WHERE s.name IN ('staging', 'dw', 'control', 'audit', 'threat', 'compliance')
  AND i.index_id > 0;

SELECT @SecurityRoleCount = COUNT(*)
FROM sys.database_principals
WHERE type = 'R' AND name IN ('Security_Analyst', 'Threat_Hunter', 'SOC_Operator', 'Security_ETL', 'Compliance_Auditor');

PRINT 'Security tables created: ' + CAST(@SecurityTableCount AS NVARCHAR(10));
PRINT 'Security stored procedures created: ' + CAST(@SecurityProcCount AS NVARCHAR(10));
PRINT 'Security indexes created: ' + CAST(@SecurityIndexCount AS NVARCHAR(10));
PRINT 'Security roles created: ' + CAST(@SecurityRoleCount AS NVARCHAR(10));

IF @GenerateSampleData = 1
BEGIN
    -- Count sample security data records
    DECLARE @AssetCount INT, @ThreatIOCCount INT, @SecurityEventCount INT, @VulnCount INT, @IncidentCount INT;
    
    SELECT @AssetCount = COUNT(*) FROM staging.Assets;
    SELECT @ThreatIOCCount = COUNT(*) FROM staging.ThreatIntelligence;
    SELECT @SecurityEventCount = COUNT(*) FROM staging.SecurityEvents;
    SELECT @VulnCount = COUNT(*) FROM staging.Vulnerabilities;
    SELECT @IncidentCount = COUNT(*) FROM staging.SecurityIncidents;
    
    PRINT '';
    PRINT 'Sample Security Data Records:';
    PRINT 'Assets: ' + CAST(@AssetCount AS NVARCHAR(10));
    PRINT 'Threat Intelligence IOCs: ' + CAST(@ThreatIOCCount AS NVARCHAR(10));
    PRINT 'Security Events: ' + CAST(@SecurityEventCount AS NVARCHAR(10));
    PRINT 'Vulnerabilities: ' + CAST(@VulnCount AS NVARCHAR(10));
    PRINT 'Security Incidents: ' + CAST(@IncidentCount AS NVARCHAR(10));
END

PRINT '';
PRINT '========================================';
PRINT 'Cybersecurity Intelligence Platform Deployment';
PRINT 'Status: COMPLETED';
PRINT 'Completed: ' + CONVERT(VARCHAR(20), GETDATE(), 120);
PRINT '========================================';

-- Final security-specific message
PRINT '';
PRINT 'Next Steps for Security Operations:';
PRINT '1. Deploy SSIS packages to SSISDB catalog';
PRINT '2. Configure threat intelligence feed connections';
PRINT '3. Set up SIEM system integrations';
PRINT '4. Configure vulnerability scanner connections';
PRINT '5. Set up SQL Agent jobs for automated security data processing';
PRINT '6. Configure security alerting and notifications';
PRINT '7. Test threat intelligence correlation';
PRINT '8. Validate security event processing';
PRINT '9. Set up security dashboards and reporting';
PRINT '10. Train security analysts on the new platform';
PRINT '';
PRINT 'Security Documentation: Documentation/Technical_Architecture.md';
PRINT 'Configuration Guide: Config/security_feeds.json';
PRINT '';
PRINT 'IMPORTANT: Ensure all threat intelligence feeds are properly';
PRINT 'configured and authenticated before production use.';
GO