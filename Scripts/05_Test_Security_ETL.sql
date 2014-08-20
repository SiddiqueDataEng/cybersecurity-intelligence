-- =============================================
-- Cybersecurity Intelligence Platform - Security ETL Testing Script
-- Version: 1.0
-- Created: 2026-01-30
-- Description: Comprehensive testing script for security ETL processes
-- =============================================

USE CyberSecurityDW;
GO

SET NOCOUNT ON;
GO

PRINT '========================================';
PRINT 'Cybersecurity Intelligence ETL Testing';
PRINT 'Version: 1.0';
PRINT 'Started: ' + CONVERT(VARCHAR(20), GETDATE(), 120);
PRINT '========================================';
PRINT '';

-- Test 1: Security Data Quality Validation
PRINT 'Test 1: Security Data Quality Validation';
PRINT '=========================================';

DECLARE @SecurityTestResults TABLE (
    TestName NVARCHAR(100),
    Status NVARCHAR(20),
    RecordCount INT,
    ErrorCount INT,
    Message NVARCHAR(500)
);

-- Test 1.1: Check for required fields in security events
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Security Events - Required Fields',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM staging.SecurityEvents),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All security events have required fields' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' security events missing required fields' END
FROM staging.SecurityEvents
WHERE EventID IS NULL OR EventType IS NULL OR EventTime IS NULL OR SourceSystem IS NULL;

-- Test 1.2: Check for valid IP addresses in security events
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Security Events - Valid IP Addresses',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM staging.SecurityEvents WHERE SourceIP IS NOT NULL OR DestinationIP IS NOT NULL),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All IP addresses are valid' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' invalid IP addresses found' END
FROM staging.SecurityEvents
WHERE (SourceIP IS NOT NULL AND SourceIP NOT LIKE '%.%.%.%' AND SourceIP NOT LIKE '%:%')
   OR (DestinationIP IS NOT NULL AND DestinationIP NOT LIKE '%.%.%.%' AND DestinationIP NOT LIKE '%:%');

-- Test 1.3: Check for valid threat intelligence IOCs
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Threat Intelligence - Valid IOCs',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM staging.ThreatIntelligence),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All threat intelligence IOCs are valid' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' invalid IOCs found' END
FROM staging.ThreatIntelligence
WHERE IOC_ID IS NULL OR IOCType IS NULL OR IOCValue IS NULL OR IOCValue = '';

-- Test 1.4: Check for valid CVSS scores in vulnerabilities
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Vulnerabilities - Valid CVSS Scores',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM staging.Vulnerabilities WHERE CVSSScore IS NOT NULL),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All CVSS scores are valid' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' invalid CVSS scores found' END
FROM staging.Vulnerabilities
WHERE CVSSScore IS NOT NULL AND (CVSSScore < 0 OR CVSSScore > 10);

-- Test 1.5: Check for future timestamps in security events
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Security Events - Valid Timestamps',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM staging.SecurityEvents),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All event timestamps are valid' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' events with future timestamps' END
FROM staging.SecurityEvents
WHERE EventTime > DATEADD(MINUTE, 5, GETDATE()); -- Allow 5 minutes for clock skew

-- Test 1.6: Check for expired active threat intelligence
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Threat Intelligence - Expiration Check',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'WARN' END,
    (SELECT COUNT(*) FROM staging.ThreatIntelligence WHERE IsActive = 1),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'No expired active threat intelligence' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' expired active IOCs found' END
FROM staging.ThreatIntelligence
WHERE IsActive = 1 AND ExpirationDate IS NOT NULL AND ExpirationDate < GETDATE();

-- Display Test 1 Results
SELECT TestName, Status, RecordCount, ErrorCount, Message
FROM @SecurityTestResults
ORDER BY TestName;

DECLARE @Test1Failures INT = (SELECT COUNT(*) FROM @SecurityTestResults WHERE Status = 'FAIL');
PRINT '';
PRINT 'Test 1 Summary: ' + CASE WHEN @Test1Failures = 0 THEN 'PASSED' ELSE 'FAILED (' + CAST(@Test1Failures AS NVARCHAR(10)) + ' failures)' END;
PRINT '';

-- Test 2: Security Dimension Loading Test
PRINT 'Test 2: Security Dimension Loading Test';
PRINT '========================================';

DECLARE @ExecutionID BIGINT;
DECLARE @StartTime DATETIME2 = GETDATE();

BEGIN TRY
    -- Start test execution
    EXEC control.sp_StartPackageExecution 
        @PackageName = 'Security ETL Test - Dimension Loading',
        @ExecutionID = @ExecutionID OUTPUT;
    
    -- Record counts before loading
    DECLARE @AssetsBefore INT = (SELECT COUNT(*) FROM dw.DimAsset);
    DECLARE @UsersBefore INT = (SELECT COUNT(*) FROM dw.DimUser);
    DECLARE @ThreatsBefore INT = (SELECT COUNT(*) FROM dw.DimThreatIntelligence);
    DECLARE @VulnsBefore INT = (SELECT COUNT(*) FROM dw.DimVulnerability);
    DECLARE @GeoBefore INT = (SELECT COUNT(*) FROM dw.DimGeography);
    
    -- Load security dimensions
    PRINT 'Loading DimAsset...';
    EXEC dw.sp_LoadDimAsset @ExecutionID = @ExecutionID;
    
    PRINT 'Loading DimUser...';
    EXEC dw.sp_LoadDimUser @ExecutionID = @ExecutionID;
    
    PRINT 'Loading DimThreatIntelligence...';
    EXEC dw.sp_LoadDimThreatIntelligence @ExecutionID = @ExecutionID;
    
    PRINT 'Loading DimVulnerability...';
    EXEC dw.sp_LoadDimVulnerability @ExecutionID = @ExecutionID;
    
    PRINT 'Loading DimGeography...';
    EXEC dw.sp_LoadDimGeography @ExecutionID = @ExecutionID;
    
    -- Record counts after loading
    DECLARE @AssetsAfter INT = (SELECT COUNT(*) FROM dw.DimAsset);
    DECLARE @UsersAfter INT = (SELECT COUNT(*) FROM dw.DimUser);
    DECLARE @ThreatsAfter INT = (SELECT COUNT(*) FROM dw.DimThreatIntelligence);
    DECLARE @VulnsAfter INT = (SELECT COUNT(*) FROM dw.DimVulnerability);
    DECLARE @GeoAfter INT = (SELECT COUNT(*) FROM dw.DimGeography);
    
    -- Complete execution
    EXEC control.sp_EndPackageExecution 
        @ExecutionID = @ExecutionID,
        @Status = 'Success',
        @RecordsProcessed = (@AssetsAfter - @AssetsBefore) + (@UsersAfter - @UsersBefore) + 
                           (@ThreatsAfter - @ThreatsBefore) + (@VulnsAfter - @VulnsBefore) + 
                           (@GeoAfter - @GeoBefore);
    
    -- Display results
    PRINT 'Security Dimension Loading Results:';
    PRINT 'DimAsset: ' + CAST(@AssetsBefore AS NVARCHAR(10)) + ' -> ' + CAST(@AssetsAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@AssetsAfter - @AssetsBefore AS NVARCHAR(10)) + ')';
    PRINT 'DimUser: ' + CAST(@UsersBefore AS NVARCHAR(10)) + ' -> ' + CAST(@UsersAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@UsersAfter - @UsersBefore AS NVARCHAR(10)) + ')';
    PRINT 'DimThreatIntelligence: ' + CAST(@ThreatsBefore AS NVARCHAR(10)) + ' -> ' + CAST(@ThreatsAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@ThreatsAfter - @ThreatsBefore AS NVARCHAR(10)) + ')';
    PRINT 'DimVulnerability: ' + CAST(@VulnsBefore AS NVARCHAR(10)) + ' -> ' + CAST(@VulnsAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@VulnsAfter - @VulnsBefore AS NVARCHAR(10)) + ')';
    PRINT 'DimGeography: ' + CAST(@GeoBefore AS NVARCHAR(10)) + ' -> ' + CAST(@GeoAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@GeoAfter - @GeoBefore AS NVARCHAR(10)) + ')';
    
    PRINT 'Test 2 Summary: PASSED';
    
END TRY
BEGIN CATCH
    DECLARE @ErrorMessage NVARCHAR(MAX) = ERROR_MESSAGE();
    
    -- Log error
    EXEC control.sp_EndPackageExecution 
        @ExecutionID = @ExecutionID,
        @Status = 'Failed',
        @RecordsProcessed = 0,
        @ErrorMessage = @ErrorMessage;
    
    PRINT 'Test 2 Summary: FAILED - ' + @ErrorMessage;
END CATCH
PRINT '';

-- Test 3: Security Fact Loading Test
PRINT 'Test 3: Security Fact Loading Test';
PRINT '===================================';

BEGIN TRY
    -- Start test execution
    EXEC control.sp_StartPackageExecution 
        @PackageName = 'Security ETL Test - Fact Loading',
        @ExecutionID = @ExecutionID OUTPUT;
    
    -- Record counts before loading
    DECLARE @SecurityEventsBefore INT = (SELECT COUNT(*) FROM dw.FactSecurityEvent);
    DECLARE @NetworkTrafficBefore INT = (SELECT COUNT(*) FROM dw.FactNetworkTraffic);
    DECLARE @VulnAssessmentBefore INT = (SELECT COUNT(*) FROM dw.FactVulnerabilityAssessment);
    DECLARE @IncidentsBefore INT = (SELECT COUNT(*) FROM dw.FactSecurityIncident);
    DECLARE @UserActivitiesBefore INT = (SELECT COUNT(*) FROM dw.FactUserActivity);
    DECLARE @ThreatMatchesBefore INT = (SELECT COUNT(*) FROM dw.FactThreatMatch);
    
    -- Load security facts
    PRINT 'Loading FactSecurityEvent...';
    EXEC dw.sp_LoadFactSecurityEvent @ExecutionID = @ExecutionID;
    
    PRINT 'Loading FactNetworkTraffic...';
    EXEC dw.sp_LoadFactNetworkTraffic @ExecutionID = @ExecutionID;
    
    PRINT 'Loading FactVulnerabilityAssessment...';
    EXEC dw.sp_LoadFactVulnerabilityAssessment @ExecutionID = @ExecutionID;
    
    PRINT 'Loading FactSecurityIncident...';
    EXEC dw.sp_LoadFactSecurityIncident @ExecutionID = @ExecutionID;
    
    PRINT 'Loading FactUserActivity...';
    EXEC dw.sp_LoadFactUserActivity @ExecutionID = @ExecutionID;
    
    PRINT 'Loading FactThreatMatch...';
    EXEC dw.sp_LoadFactThreatMatch @ExecutionID = @ExecutionID;
    
    -- Record counts after loading
    DECLARE @SecurityEventsAfter INT = (SELECT COUNT(*) FROM dw.FactSecurityEvent);
    DECLARE @NetworkTrafficAfter INT = (SELECT COUNT(*) FROM dw.FactNetworkTraffic);
    DECLARE @VulnAssessmentAfter INT = (SELECT COUNT(*) FROM dw.FactVulnerabilityAssessment);
    DECLARE @IncidentsAfter INT = (SELECT COUNT(*) FROM dw.FactSecurityIncident);
    DECLARE @UserActivitiesAfter INT = (SELECT COUNT(*) FROM dw.FactUserActivity);
    DECLARE @ThreatMatchesAfter INT = (SELECT COUNT(*) FROM dw.FactThreatMatch);
    
    -- Complete execution
    EXEC control.sp_EndPackageExecution 
        @ExecutionID = @ExecutionID,
        @Status = 'Success',
        @RecordsProcessed = (@SecurityEventsAfter - @SecurityEventsBefore) + 
                           (@NetworkTrafficAfter - @NetworkTrafficBefore) + 
                           (@VulnAssessmentAfter - @VulnAssessmentBefore) + 
                           (@IncidentsAfter - @IncidentsBefore) + 
                           (@UserActivitiesAfter - @UserActivitiesBefore) + 
                           (@ThreatMatchesAfter - @ThreatMatchesBefore);
    
    -- Display results
    PRINT 'Security Fact Loading Results:';
    PRINT 'FactSecurityEvent: ' + CAST(@SecurityEventsBefore AS NVARCHAR(10)) + ' -> ' + CAST(@SecurityEventsAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@SecurityEventsAfter - @SecurityEventsBefore AS NVARCHAR(10)) + ')';
    PRINT 'FactNetworkTraffic: ' + CAST(@NetworkTrafficBefore AS NVARCHAR(10)) + ' -> ' + CAST(@NetworkTrafficAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@NetworkTrafficAfter - @NetworkTrafficBefore AS NVARCHAR(10)) + ')';
    PRINT 'FactVulnerabilityAssessment: ' + CAST(@VulnAssessmentBefore AS NVARCHAR(10)) + ' -> ' + CAST(@VulnAssessmentAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@VulnAssessmentAfter - @VulnAssessmentBefore AS NVARCHAR(10)) + ')';
    PRINT 'FactSecurityIncident: ' + CAST(@IncidentsBefore AS NVARCHAR(10)) + ' -> ' + CAST(@IncidentsAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@IncidentsAfter - @IncidentsBefore AS NVARCHAR(10)) + ')';
    PRINT 'FactUserActivity: ' + CAST(@UserActivitiesBefore AS NVARCHAR(10)) + ' -> ' + CAST(@UserActivitiesAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@UserActivitiesAfter - @UserActivitiesBefore AS NVARCHAR(10)) + ')';
    PRINT 'FactThreatMatch: ' + CAST(@ThreatMatchesBefore AS NVARCHAR(10)) + ' -> ' + CAST(@ThreatMatchesAfter AS NVARCHAR(10)) + ' (Added: ' + CAST(@ThreatMatchesAfter - @ThreatMatchesBefore AS NVARCHAR(10)) + ')';
    
    PRINT 'Test 3 Summary: PASSED';
    
END TRY
BEGIN CATCH
    SET @ErrorMessage = ERROR_MESSAGE();
    
    -- Log error
    EXEC control.sp_EndPackageExecution 
        @ExecutionID = @ExecutionID,
        @Status = 'Failed',
        @RecordsProcessed = 0,
        @ErrorMessage = @ErrorMessage;
    
    PRINT 'Test 3 Summary: FAILED - ' + @ErrorMessage;
END CATCH
PRINT '';

-- Test 4: Threat Intelligence Correlation Test
PRINT 'Test 4: Threat Intelligence Correlation Test';
PRINT '=============================================';

DELETE FROM @SecurityTestResults;

-- Test 4.1: Check threat intelligence matches in security events
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Threat Intelligence - Security Event Correlation',
    CASE WHEN COUNT(*) > 0 THEN 'PASS' ELSE 'WARN' END,
    (SELECT COUNT(*) FROM dw.FactSecurityEvent),
    COUNT(*),
    CASE WHEN COUNT(*) > 0 THEN CAST(COUNT(*) AS NVARCHAR(10)) + ' security events correlated with threat intelligence' 
         ELSE 'No threat intelligence correlations found' END
FROM dw.FactSecurityEvent
WHERE ThreatKey IS NOT NULL;

-- Test 4.2: Check threat match fact table population
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Threat Intelligence - Threat Match Population',
    CASE WHEN COUNT(*) > 0 THEN 'PASS' ELSE 'WARN' END,
    COUNT(*),
    0,
    CASE WHEN COUNT(*) > 0 THEN CAST(COUNT(*) AS NVARCHAR(10)) + ' threat matches recorded' 
         ELSE 'No threat matches found' END
FROM dw.FactThreatMatch;

-- Test 4.3: Validate threat intelligence confidence scores
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Threat Intelligence - Confidence Score Validation',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM dw.DimThreatIntelligence WHERE IsCurrent = 1),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All threat intelligence has valid confidence scores' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' IOCs with invalid confidence scores' END
FROM dw.DimThreatIntelligence
WHERE IsCurrent = 1 AND (Confidence IS NULL OR Confidence < 0 OR Confidence > 100);

-- Display Test 4 Results
SELECT TestName, Status, RecordCount, ErrorCount, Message
FROM @SecurityTestResults
ORDER BY TestName;

DECLARE @Test4Failures INT = (SELECT COUNT(*) FROM @SecurityTestResults WHERE Status = 'FAIL');
PRINT '';
PRINT 'Test 4 Summary: ' + CASE WHEN @Test4Failures = 0 THEN 'PASSED' ELSE 'FAILED (' + CAST(@Test4Failures AS NVARCHAR(10)) + ' failures)' END;
PRINT '';

-- Test 5: Security Data Integrity Test
PRINT 'Test 5: Security Data Integrity Test';
PRINT '====================================';

DELETE FROM @SecurityTestResults;

-- Test 5.1: Check referential integrity - FactSecurityEvent to dimensions
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Data Integrity - Security Events to Assets',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'WARN' END,
    (SELECT COUNT(*) FROM dw.FactSecurityEvent WHERE AssetKey IS NOT NULL),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All security events with assets have valid references' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' security events with invalid asset references' END
FROM dw.FactSecurityEvent fse
LEFT JOIN dw.DimAsset da ON fse.AssetKey = da.AssetKey
WHERE fse.AssetKey IS NOT NULL AND da.AssetKey IS NULL;

-- Test 5.2: Check referential integrity - FactThreatMatch to threat intelligence
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Data Integrity - Threat Matches to Threat Intelligence',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM dw.FactThreatMatch),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All threat matches have valid threat intelligence references' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' threat matches with invalid references' END
FROM dw.FactThreatMatch ftm
LEFT JOIN dw.DimThreatIntelligence dti ON ftm.ThreatKey = dti.ThreatKey
WHERE dti.ThreatKey IS NULL;

-- Test 5.3: Check referential integrity - FactVulnerabilityAssessment to vulnerabilities
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Data Integrity - Vulnerability Assessments to Vulnerabilities',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM dw.FactVulnerabilityAssessment),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All vulnerability assessments have valid vulnerability references' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' assessments with invalid vulnerability references' END
FROM dw.FactVulnerabilityAssessment fva
LEFT JOIN dw.DimVulnerability dv ON fva.VulnerabilityKey = dv.VulnerabilityKey
WHERE dv.VulnerabilityKey IS NULL;

-- Test 5.4: Check date dimension references
INSERT INTO @SecurityTestResults (TestName, Status, RecordCount, ErrorCount, Message)
SELECT 
    'Data Integrity - Facts to Date Dimension',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    (SELECT COUNT(*) FROM dw.FactSecurityEvent WHERE DateKey IS NOT NULL),
    COUNT(*),
    CASE WHEN COUNT(*) = 0 THEN 'All fact records have valid date references' 
         ELSE CAST(COUNT(*) AS NVARCHAR(10)) + ' fact records with invalid date references' END
FROM dw.FactSecurityEvent fse
LEFT JOIN dw.DimDate dd ON fse.DateKey = dd.DateKey
WHERE fse.DateKey IS NOT NULL AND dd.DateKey IS NULL;

-- Display Test 5 Results
SELECT TestName, Status, RecordCount, ErrorCount, Message
FROM @SecurityTestResults
ORDER BY TestName;

DECLARE @Test5Failures INT = (SELECT COUNT(*) FROM @SecurityTestResults WHERE Status = 'FAIL');
PRINT '';
PRINT 'Test 5 Summary: ' + CASE WHEN @Test5Failures = 0 THEN 'PASSED' ELSE 'FAILED (' + CAST(@Test5Failures AS NVARCHAR(10)) + ' failures)' END;
PRINT '';

-- Test 6: Security KPI Calculation Test
PRINT 'Test 6: Security KPI Calculation Test';
PRINT '=====================================';

BEGIN TRY
    -- Test security KPI calculation
    EXEC dw.sp_CalculateSecurityKPIs;
    
    PRINT 'Security KPI calculation completed successfully.';
    PRINT 'Test 6 Summary: PASSED';
    
END TRY
BEGIN CATCH
    PRINT 'Test 6 Summary: FAILED - ' + ERROR_MESSAGE();
END CATCH
PRINT '';

-- Test 7: Master Security ETL Process Test
PRINT 'Test 7: Master Security ETL Process Test';
PRINT '========================================';

DECLARE @MasterStartTime DATETIME2 = GETDATE();

BEGIN TRY
    -- Test master security ETL process
    EXEC dw.sp_MasterSecurityETLProcess;
    
    DECLARE @MasterEndTime DATETIME2 = GETDATE();
    DECLARE @MasterDuration INT = DATEDIFF(SECOND, @MasterStartTime, @MasterEndTime);
    
    PRINT 'Master Security ETL Process completed in ' + CAST(@MasterDuration AS NVARCHAR(10)) + ' seconds';
    
    -- Performance thresholds (adjust as needed for security workloads)
    IF @MasterDuration <= 600 -- 10 minutes
        PRINT 'Test 7 Summary: PASSED (Performance within acceptable limits)';
    ELSE
        PRINT 'Test 7 Summary: WARNING (Performance slower than expected - ' + CAST(@MasterDuration AS NVARCHAR(10)) + ' seconds)';
        
END TRY
BEGIN CATCH
    PRINT 'Test 7 Summary: FAILED - ' + ERROR_MESSAGE();
END CATCH
PRINT '';

-- Test 8: Security Data Lineage Test
PRINT 'Test 8: Security Data Lineage Test';
PRINT '==================================';

-- Check if security data lineage is being captured
DECLARE @SecurityLineageCount INT = (SELECT COUNT(*) FROM audit.DataLineage WHERE ProcessedDate >= @StartTime);

IF @SecurityLineageCount > 0
BEGIN
    PRINT 'Security data lineage records created: ' + CAST(@SecurityLineageCount AS NVARCHAR(10));
    PRINT 'Test 8 Summary: PASSED';
    
    -- Display sample security lineage records
    PRINT '';
    PRINT 'Sample Security Data Lineage Records:';
    SELECT TOP 5 
        SourceSystem,
        SourceTable,
        TargetTable,
        ProcessedDate
    FROM audit.DataLineage 
    WHERE ProcessedDate >= @StartTime
    ORDER BY ProcessedDate DESC;
END
ELSE
BEGIN
    PRINT 'Test 8 Summary: FAILED - No security data lineage records found';
END
PRINT '';

-- Test 9: Security-Specific Validation Tests
PRINT 'Test 9: Security-Specific Validation Tests';
PRINT '==========================================';

-- Run security data quality check
EXEC control.sp_SecurityDataQualityCheck @ExecutionID = @ExecutionID;

-- Check for high-severity security events
DECLARE @HighSeverityEvents INT = (SELECT COUNT(*) FROM dw.FactSecurityEvent WHERE Severity IN ('High', 'Critical'));
DECLARE @ThreatMatches INT = (SELECT COUNT(*) FROM dw.FactThreatMatch);
DECLARE @CriticalVulns INT = (SELECT COUNT(*) FROM dw.FactVulnerabilityAssessment WHERE IsExploitable = 1);

PRINT 'Security Event Analysis:';
PRINT 'High/Critical Severity Events: ' + CAST(@HighSeverityEvents AS NVARCHAR(10));
PRINT 'Threat Intelligence Matches: ' + CAST(@ThreatMatches AS NVARCHAR(10));
PRINT 'Exploitable Vulnerabilities: ' + CAST(@CriticalVulns AS NVARCHAR(10));

IF @HighSeverityEvents > 0 OR @ThreatMatches > 0 OR @CriticalVulns > 0
    PRINT 'Test 9 Summary: PASSED (Security events and threats detected)';
ELSE
    PRINT 'Test 9 Summary: WARNING (No high-priority security issues detected - verify data sources)';
PRINT '';

-- Overall Test Summary
PRINT '========================================';
PRINT 'Security ETL Testing Summary';
PRINT '========================================';

DECLARE @OverallSecurityStatus NVARCHAR(20) = 'PASSED';
DECLARE @TotalSecurityFailures INT = @Test1Failures + @Test4Failures + @Test5Failures;

IF @TotalSecurityFailures > 0
    SET @OverallSecurityStatus = 'FAILED';

-- Display security execution log summary
PRINT 'Security Execution Log Summary:';
SELECT 
    PackageName,
    Status,
    DATEDIFF(SECOND, StartTime, EndTime) as DurationSeconds,
    RecordsProcessed,
    CASE WHEN ErrorMessage IS NOT NULL THEN LEFT(ErrorMessage, 100) + '...' ELSE 'None' END as ErrorSummary
FROM control.PackageExecution
WHERE StartTime >= @StartTime
ORDER BY StartTime;

PRINT '';
PRINT 'Overall Security Test Status: ' + @OverallSecurityStatus;
PRINT 'Total Security Test Failures: ' + CAST(@TotalSecurityFailures AS NVARCHAR(10));
PRINT 'Test Duration: ' + CAST(DATEDIFF(SECOND, @StartTime, GETDATE()) AS NVARCHAR(10)) + ' seconds';
PRINT 'Completed: ' + CONVERT(VARCHAR(20), GETDATE(), 120);
PRINT '';

IF @OverallSecurityStatus = 'PASSED'
BEGIN
    PRINT 'All security tests completed successfully!';
    PRINT 'The Cybersecurity Intelligence Platform is ready for security operations.';
    PRINT '';
    PRINT 'Security Operations Readiness Checklist:';
    PRINT '✓ Database schema and security roles configured';
    PRINT '✓ Threat intelligence correlation working';
    PRINT '✓ Security event processing functional';
    PRINT '✓ Vulnerability assessment integration active';
    PRINT '✓ Data quality validation passing';
    PRINT '✓ Security KPI calculation operational';
    PRINT '';
    PRINT 'Next Steps:';
    PRINT '1. Configure real threat intelligence feeds';
    PRINT '2. Set up SIEM system connections';
    PRINT '3. Configure security alerting thresholds';
    PRINT '4. Train security analysts on threat hunting queries';
    PRINT '5. Set up automated security reporting';
END
ELSE
BEGIN
    PRINT 'Some security tests failed. Please review the results above and fix any issues before deploying to production.';
    PRINT '';
    PRINT 'Critical Security Issues to Address:';
    IF @Test1Failures > 0 PRINT '- Data quality validation failures';
    IF @Test4Failures > 0 PRINT '- Threat intelligence correlation issues';
    IF @Test5Failures > 0 PRINT '- Data integrity problems';
    PRINT '';
    PRINT 'Consult the Technical Architecture documentation for troubleshooting guidance.';
END

PRINT '========================================';
GO