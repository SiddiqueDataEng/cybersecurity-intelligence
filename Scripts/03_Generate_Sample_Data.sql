-- =============================================
-- Cybersecurity Intelligence Platform - Sample Data Generation
-- Version: 1.0
-- Created: 2026-01-30
-- =============================================

USE CyberSecurityDW;
GO

-- =============================================
-- Populate Date and Time Dimensions First
-- =============================================

PRINT 'Populating Date and Time Dimensions...';
EXEC dw.sp_PopulateDateDimension @StartDate = '2023-01-01', @EndDate = '2026-12-31';
EXEC dw.sp_PopulateTimeDimension;

-- =============================================
-- Generate Sample Assets
-- =============================================

PRINT 'Generating sample assets...';

INSERT INTO staging.Assets (
    AssetID, SourceSystem, AssetName, AssetType, IPAddress, MACAddress,
    HostName, OperatingSystem, OSVersion, Department, Owner, Location,
    Criticality, BusinessFunction, LastSeen, IsActive, LoadDate
) VALUES
-- Servers
('AST001', 'CMDB', 'Domain Controller 01', 'Server', '10.1.1.10', '00:50:56:C0:00:01', 'DC01.corp.local', 'Windows Server 2019', '10.0.17763', 'IT', 'John Smith', 'Data Center A', 'Critical', 'Authentication', GETDATE(), 1, GETDATE()),
('AST002', 'CMDB', 'Exchange Server 01', 'Server', '10.1.1.20', '00:50:56:C0:00:02', 'EX01.corp.local', 'Windows Server 2019', '10.0.17763', 'IT', 'Jane Doe', 'Data Center A', 'High', 'Email', GETDATE(), 1, GETDATE()),
('AST003', 'CMDB', 'SQL Server 01', 'Server', '10.1.2.10', '00:50:56:C0:00:03', 'SQL01.corp.local', 'Windows Server 2019', '10.0.17763', 'IT', 'Bob Wilson', 'Data Center B', 'Critical', 'Database', GETDATE(), 1, GETDATE()),
('AST004', 'CMDB', 'Web Server 01', 'Server', '10.1.3.10', '00:50:56:C0:00:04', 'WEB01.corp.local', 'Ubuntu Server 20.04', '20.04.3', 'IT', 'Alice Johnson', 'DMZ', 'High', 'Web Services', GETDATE(), 1, GETDATE()),
('AST005', 'CMDB', 'File Server 01', 'Server', '10.1.1.30', '00:50:56:C0:00:05', 'FS01.corp.local', 'Windows Server 2019', '10.0.17763', 'IT', 'Mike Davis', 'Data Center A', 'Medium', 'File Storage', GETDATE(), 1, GETDATE()),
-- Workstations
('AST006', 'CMDB', 'CEO Workstation', 'Workstation', '10.2.1.100', '00:50:56:C0:00:06', 'CEO-WS01', 'Windows 11 Pro', '22H2', 'Executive', 'CEO Office', 'Office Floor 10', 'High', 'Executive Operations', GETDATE(), 1, GETDATE()),
('AST007', 'CMDB', 'HR Workstation 01', 'Workstation', '10.2.2.101', '00:50:56:C0:00:07', 'HR-WS01', 'Windows 11 Pro', '22H2', 'Human Resources', 'Sarah Miller', 'Office Floor 5', 'Medium', 'HR Operations', GETDATE(), 1, GETDATE()),
('AST008', 'CMDB', 'Finance Workstation 01', 'Workstation', '10.2.3.102', '00:50:56:C0:00:08', 'FIN-WS01', 'Windows 11 Pro', '22H2', 'Finance', 'Tom Anderson', 'Office Floor 8', 'High', 'Financial Operations', GETDATE(), 1, GETDATE()),
('AST009', 'CMDB', 'Dev Workstation 01', 'Workstation', '10.2.4.103', '00:50:56:C0:00:09', 'DEV-WS01', 'macOS Monterey', '12.6', 'Engineering', 'Lisa Chen', 'Office Floor 3', 'Medium', 'Software Development', GETDATE(), 1, GETDATE()),
('AST010', 'CMDB', 'Marketing Laptop 01', 'Laptop', '10.2.5.104', '00:50:56:C0:00:10', 'MKT-LT01', 'Windows 11 Pro', '22H2', 'Marketing', 'David Brown', 'Remote', 'Low', 'Marketing Operations', GETDATE(), 1, GETDATE()),
-- Network Equipment
('AST011', 'CMDB', 'Core Switch 01', 'Network Device', '10.1.0.1', '00:50:56:C0:00:11', 'SW-CORE-01', 'Cisco IOS', '15.2', 'IT', 'Network Team', 'Data Center A', 'Critical', 'Network Infrastructure', GETDATE(), 1, GETDATE()),
('AST012', 'CMDB', 'Firewall 01', 'Security Device', '10.1.0.2', '00:50:56:C0:00:12', 'FW-EDGE-01', 'Palo Alto PAN-OS', '10.1', 'IT', 'Security Team', 'DMZ', 'Critical', 'Network Security', GETDATE(), 1, GETDATE()),
('AST013', 'CMDB', 'Wireless Controller', 'Network Device', '10.1.0.3', '00:50:56:C0:00:13', 'WLC-01', 'Cisco WLC', '8.10', 'IT', 'Network Team', 'Data Center A', 'High', 'Wireless Infrastructure', GETDATE(), 1, GETDATE()),
-- IoT and Other Devices
('AST014', 'CMDB', 'Security Camera 01', 'IoT Device', '10.3.1.50', '00:50:56:C0:00:14', 'CAM-01', 'Embedded Linux', '4.19', 'Security', 'Security Team', 'Lobby', 'Low', 'Physical Security', GETDATE(), 1, GETDATE()),
('AST015', 'CMDB', 'Printer Finance 01', 'Printer', '10.2.3.200', '00:50:56:C0:00:15', 'PRT-FIN-01', 'Embedded OS', '1.0', 'Finance', 'Office Manager', 'Office Floor 8', 'Low', 'Document Services', GETDATE(), 1, GETDATE());

-- =============================================
-- Generate Sample Threat Intelligence
-- =============================================

PRINT 'Generating sample threat intelligence...';

INSERT INTO staging.ThreatIntelligence (
    IOC_ID, SourceFeed, IOCType, IOCValue, ThreatType, Confidence, Severity,
    ThreatActor, Campaign, Malware, TTP, Description, Tags, FirstSeen,
    LastSeen, ExpirationDate, IsActive, LoadDate
) VALUES
-- Malicious IPs
('IOC001', 'ThreatFeed_Alpha', 'IP', '192.168.100.50', 'Command and Control', 85.5, 'High', 'APT29', 'CozyBear Campaign', 'Cobalt Strike', 'T1071.001', 'Known C2 server for APT29 operations', 'apt,c2,cozy-bear', '2024-01-15', '2024-01-30', '2024-06-30', 1, GETDATE()),
('IOC002', 'ThreatFeed_Beta', 'IP', '203.0.113.45', 'Botnet', 92.3, 'Critical', 'Lazarus Group', 'Operation DreamJob', 'BLINDINGCAN', 'T1105', 'Botnet command and control infrastructure', 'botnet,lazarus,dreamjob', '2024-01-10', '2024-01-29', '2024-07-10', 1, GETDATE()),
('IOC003', 'ThreatFeed_Gamma', 'IP', '198.51.100.123', 'Phishing', 78.9, 'Medium', 'FIN7', 'Carbanak Campaign', 'Carbanak', 'T1566.001', 'Phishing infrastructure hosting malicious payloads', 'phishing,fin7,carbanak', '2024-01-20', '2024-01-28', '2024-05-20', 1, GETDATE()),
-- Malicious Domains
('IOC004', 'ThreatFeed_Alpha', 'Domain', 'malicious-update.com', 'Malware Distribution', 88.7, 'High', 'APT1', 'Comment Crew', 'PoisonIvy', 'T1189', 'Domain serving malware disguised as software updates', 'malware,apt1,poisonivy', '2024-01-12', '2024-01-30', '2024-08-12', 1, GETDATE()),
('IOC005', 'ThreatFeed_Delta', 'Domain', 'secure-banking-login.net', 'Phishing', 95.2, 'Critical', 'Evil Corp', 'Banking Trojan Campaign', 'Zeus', 'T1566.002', 'Phishing domain mimicking legitimate banking sites', 'phishing,banking,zeus', '2024-01-18', '2024-01-30', '2024-04-18', 1, GETDATE()),
-- File Hashes
('IOC006', 'ThreatFeed_Beta', 'Hash', 'a1b2c3d4e5f6789012345678901234567890abcd', 'Malware', 91.4, 'High', 'Conti', 'Conti Ransomware', 'Conti', 'T1486', 'SHA-1 hash of Conti ransomware payload', 'ransomware,conti,hash', '2024-01-14', '2024-01-29', '2024-12-31', 1, GETDATE()),
('IOC007', 'ThreatFeed_Epsilon', 'Hash', 'f9e8d7c6b5a4321098765432109876543210fedc', 'Trojan', 83.6, 'Medium', 'Emotet', 'Emotet Campaign', 'Emotet', 'T1055', 'MD5 hash of Emotet banking trojan', 'trojan,emotet,banking', '2024-01-16', '2024-01-28', '2024-10-16', 1, GETDATE()),
-- URLs
('IOC008', 'ThreatFeed_Zeta', 'URL', 'http://suspicious-download.org/update.exe', 'Malware Distribution', 87.1, 'High', 'TA505', 'ServHelper Campaign', 'ServHelper', 'T1204.002', 'URL hosting malicious executable files', 'malware,ta505,servhelper', '2024-01-22', '2024-01-30', '2024-07-22', 1, GETDATE()),
-- Email Addresses
('IOC009', 'ThreatFeed_Eta', 'Email', 'admin@fake-company.com', 'Phishing', 79.8, 'Medium', 'Scattered Spider', 'SIM Swapping Campaign', 'Social Engineering', 'T1566.001', 'Email address used in spear phishing campaigns', 'phishing,social-engineering', '2024-01-25', '2024-01-30', '2024-06-25', 1, GETDATE()),
-- Registry Keys
('IOC010', 'ThreatFeed_Theta', 'Registry', 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SecurityUpdate', 'Persistence', 86.3, 'High', 'APT40', 'Leviathan Campaign', 'China Chopper', 'T1547.001', 'Registry key used for malware persistence', 'persistence,apt40,registry', '2024-01-19', '2024-01-29', '2024-09-19', 1, GETDATE());

-- =============================================
-- Generate Sample Security Events
-- =============================================

PRINT 'Generating sample security events...';

DECLARE @EventCounter INT = 1;
DECLARE @CurrentDateTime DATETIME2 = DATEADD(DAY, -7, GETDATE()); -- Start 7 days ago
DECLARE @EventID NVARCHAR(100);
DECLARE @SourceIP NVARCHAR(45);
DECLARE @DestIP NVARCHAR(45);
DECLARE @EventType NVARCHAR(100);
DECLARE @Severity NVARCHAR(20);

-- Array of event types and severities for realistic data
DECLARE @EventTypes TABLE (EventType NVARCHAR(100), Severity NVARCHAR(20), ThreatScore DECIMAL(5,2));
INSERT INTO @EventTypes VALUES 
('Failed Login Attempt', 'Low', 25.0),
('Successful Login', 'Info', 5.0),
('Malware Detection', 'Critical', 95.0),
('Suspicious Network Activity', 'High', 75.0),
('Unauthorized Access Attempt', 'High', 80.0),
('Data Exfiltration Attempt', 'Critical', 90.0),
('Privilege Escalation', 'High', 85.0),
('Brute Force Attack', 'High', 70.0),
('Port Scan Detected', 'Medium', 45.0),
('File Integrity Violation', 'Medium', 55.0),
('Suspicious Process Execution', 'High', 78.0),
('Network Intrusion Attempt', 'Critical', 88.0),
('Phishing Email Detected', 'Medium', 60.0),
('Ransomware Activity', 'Critical', 98.0),
('Insider Threat Indicator', 'High', 82.0);

-- Generate 500 security events
WHILE @EventCounter <= 500
BEGIN
    SET @EventID = 'EVT' + RIGHT('000000' + CAST(@EventCounter AS VARCHAR(6)), 6);
    
    -- Select random event type
    SELECT TOP 1 @EventType = EventType, @Severity = Severity
    FROM @EventTypes
    ORDER BY NEWID();
    
    -- Generate realistic IP addresses
    SET @SourceIP = CASE 
        WHEN @EventCounter % 10 = 0 THEN '192.168.100.50' -- Known threat IP
        WHEN @EventCounter % 15 = 0 THEN '203.0.113.45'   -- Known threat IP
        WHEN @EventCounter % 3 = 0 THEN '10.' + CAST((1 + @EventCounter % 3) AS NVARCHAR(3)) + '.' + CAST((1 + @EventCounter % 255) AS NVARCHAR(3)) + '.' + CAST((10 + @EventCounter % 245) AS NVARCHAR(3))
        ELSE CAST((1 + @EventCounter % 254) AS NVARCHAR(3)) + '.' + CAST((1 + @EventCounter % 254) AS NVARCHAR(3)) + '.' + CAST((1 + @EventCounter % 254) AS NVARCHAR(3)) + '.' + CAST((1 + @EventCounter % 254) AS NVARCHAR(3))
    END;
    
    SET @DestIP = '10.' + CAST((1 + @EventCounter % 3) AS NVARCHAR(3)) + '.' + CAST((1 + @EventCounter % 255) AS NVARCHAR(3)) + '.' + CAST((10 + @EventCounter % 245) AS NVARCHAR(3));
    
    INSERT INTO staging.SecurityEvents (
        EventID, SourceSystem, EventTime, EventType, Severity, SourceIP,
        DestinationIP, SourcePort, DestinationPort, Protocol, UserName,
        HostName, ProcessName, CommandLine, EventDescription, RawLog,
        GeoLocation, ThreatScore, LoadDate
    ) VALUES (
        @EventID,
        CASE @EventCounter % 4
            WHEN 0 THEN 'Splunk'
            WHEN 1 THEN 'QRadar'
            WHEN 2 THEN 'Sentinel'
            ELSE 'ArcSight'
        END,
        @CurrentDateTime,
        @EventType,
        @Severity,
        @SourceIP,
        @DestIP,
        1024 + (@EventCounter % 64511), -- Random high port
        CASE @EventType
            WHEN 'Failed Login Attempt' THEN 3389
            WHEN 'Successful Login' THEN 3389
            WHEN 'Suspicious Network Activity' THEN 80
            WHEN 'Data Exfiltration Attempt' THEN 443
            ELSE 80 + (@EventCounter % 8920)
        END,
        CASE @EventCounter % 4
            WHEN 0 THEN 'TCP'
            WHEN 1 THEN 'UDP'
            WHEN 2 THEN 'ICMP'
            ELSE 'TCP'
        END,
        CASE @EventCounter % 10
            WHEN 0 THEN 'admin'
            WHEN 1 THEN 'jsmith'
            WHEN 2 THEN 'jdoe'
            WHEN 3 THEN 'bwilson'
            WHEN 4 THEN 'ajohnson'
            WHEN 5 THEN 'mdavis'
            WHEN 6 THEN 'smiller'
            WHEN 7 THEN 'tanderson'
            WHEN 8 THEN 'lchen'
            ELSE 'dbrown'
        END,
        CASE @EventCounter % 15
            WHEN 0 THEN 'DC01.corp.local'
            WHEN 1 THEN 'EX01.corp.local'
            WHEN 2 THEN 'SQL01.corp.local'
            WHEN 3 THEN 'WEB01.corp.local'
            WHEN 4 THEN 'FS01.corp.local'
            WHEN 5 THEN 'CEO-WS01'
            WHEN 6 THEN 'HR-WS01'
            WHEN 7 THEN 'FIN-WS01'
            WHEN 8 THEN 'DEV-WS01'
            WHEN 9 THEN 'MKT-LT01'
            ELSE 'UNKNOWN-HOST'
        END,
        CASE @EventType
            WHEN 'Malware Detection' THEN 'malware.exe'
            WHEN 'Suspicious Process Execution' THEN 'powershell.exe'
            WHEN 'Privilege Escalation' THEN 'cmd.exe'
            WHEN 'Ransomware Activity' THEN 'encrypt.exe'
            ELSE 'svchost.exe'
        END,
        CASE @EventType
            WHEN 'Suspicious Process Execution' THEN 'powershell.exe -enc <base64_encoded_command>'
            WHEN 'Privilege Escalation' THEN 'cmd.exe /c net user admin password123 /add'
            ELSE NULL
        END,
        @EventType + ' detected from ' + @SourceIP + ' targeting ' + @DestIP + 
        CASE WHEN @SourceIP IN ('192.168.100.50', '203.0.113.45') THEN ' - THREAT INTELLIGENCE MATCH' ELSE '' END,
        'Raw log entry for event ' + @EventID + ' - ' + @EventType,
        CASE 
            WHEN @SourceIP LIKE '10.%' THEN 'Internal'
            WHEN @SourceIP LIKE '192.168.%' THEN 'Internal'
            WHEN @SourceIP LIKE '172.%' THEN 'Internal'
            ELSE 'External - Unknown'
        END,
        (SELECT ThreatScore FROM @EventTypes WHERE EventType = @EventType),
        GETDATE()
    );
    
    SET @EventCounter = @EventCounter + 1;
    
    -- Advance time by 1-30 minutes randomly
    SET @CurrentDateTime = DATEADD(MINUTE, 1 + (@EventCounter % 30), @CurrentDateTime);
    
    -- Reset to current time if we've gone too far into the future
    IF @CurrentDateTime > GETDATE()
        SET @CurrentDateTime = DATEADD(MINUTE, -(@EventCounter % 60), GETDATE());
END

-- =============================================
-- Generate Sample Network Traffic
-- =============================================

PRINT 'Generating sample network traffic...';

DECLARE @TrafficCounter INT = 1;
SET @CurrentDateTime = DATEADD(DAY, -1, GETDATE()); -- Start 1 day ago

WHILE @TrafficCounter <= 200
BEGIN
    INSERT INTO staging.NetworkTraffic (
        TrafficID, SourceSystem, Timestamp, SourceIP, DestinationIP,
        SourcePort, DestinationPort, Protocol, BytesSent, BytesReceived,
        PacketsSent, PacketsReceived, Duration, Action, RuleName,
        DeviceName, LoadDate
    ) VALUES (
        'TRF' + RIGHT('000000' + CAST(@TrafficCounter AS VARCHAR(6)), 6),
        CASE @TrafficCounter % 3
            WHEN 0 THEN 'Palo Alto'
            WHEN 1 THEN 'Cisco ASA'
            ELSE 'Fortinet'
        END,
        @CurrentDateTime,
        CASE 
            WHEN @TrafficCounter % 20 = 0 THEN '192.168.100.50' -- Known threat IP
            WHEN @TrafficCounter % 25 = 0 THEN '203.0.113.45'   -- Known threat IP
            ELSE CAST((1 + @TrafficCounter % 254) AS NVARCHAR(3)) + '.' + CAST((1 + @TrafficCounter % 254) AS NVARCHAR(3)) + '.' + CAST((1 + @TrafficCounter % 254) AS NVARCHAR(3)) + '.' + CAST((1 + @TrafficCounter % 254) AS NVARCHAR(3))
        END,
        '10.' + CAST((1 + @TrafficCounter % 3) AS NVARCHAR(3)) + '.' + CAST((1 + @TrafficCounter % 255) AS NVARCHAR(3)) + '.' + CAST((10 + @TrafficCounter % 245) AS NVARCHAR(3)),
        1024 + (@TrafficCounter % 64511),
        CASE @TrafficCounter % 10
            WHEN 0 THEN 80
            WHEN 1 THEN 443
            WHEN 2 THEN 22
            WHEN 3 THEN 3389
            WHEN 4 THEN 21
            WHEN 5 THEN 25
            WHEN 6 THEN 53
            WHEN 7 THEN 110
            WHEN 8 THEN 143
            ELSE 8080
        END,
        CASE @TrafficCounter % 3
            WHEN 0 THEN 'TCP'
            WHEN 1 THEN 'UDP'
            ELSE 'TCP'
        END,
        1000 + (@TrafficCounter * 150),
        800 + (@TrafficCounter * 120),
        10 + (@TrafficCounter % 100),
        8 + (@TrafficCounter % 80),
        (@TrafficCounter % 300) / 100.0,
        CASE 
            WHEN @TrafficCounter % 30 = 0 THEN 'Block'
            WHEN @TrafficCounter % 40 = 0 THEN 'Deny'
            ELSE 'Allow'
        END,
        'Rule_' + CAST((@TrafficCounter % 50) + 1 AS NVARCHAR(10)),
        'FW-EDGE-01',
        GETDATE()
    );
    
    SET @TrafficCounter = @TrafficCounter + 1;
    SET @CurrentDateTime = DATEADD(SECOND, 30 + (@TrafficCounter % 120), @CurrentDateTime);
END

-- =============================================
-- Generate Sample Vulnerabilities
-- =============================================

PRINT 'Generating sample vulnerabilities...';

INSERT INTO staging.Vulnerabilities (
    VulnerabilityID, SourceSystem, ScanDate, HostName, IPAddress, CVEID,
    CVSSScore, CVSSVector, Severity, VulnerabilityName, Description,
    Solution, Port, Service, OperatingSystem, AssetOwner, BusinessUnit,
    Status, FirstDetected, LastSeen, LoadDate
) VALUES
('VULN001', 'Nessus', DATEADD(DAY, -1, GETDATE()), 'WEB01.corp.local', '10.1.3.10', 'CVE-2023-44487', 9.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Critical', 'HTTP/2 Rapid Reset Attack', 'The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly', 'Update to latest version of web server software', 80, 'HTTP', 'Ubuntu Server 20.04', 'Alice Johnson', 'IT', 'Open', DATEADD(DAY, -5, GETDATE()), DATEADD(DAY, -1, GETDATE()), GETDATE()),
('VULN002', 'Nessus', DATEADD(DAY, -1, GETDATE()), 'SQL01.corp.local', '10.1.2.10', 'CVE-2023-36884', 8.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', 'High', 'Microsoft Office Remote Code Execution', 'Microsoft Office is vulnerable to remote code execution when opening specially crafted files', 'Apply Microsoft security updates', 1433, 'SQL Server', 'Windows Server 2019', 'Bob Wilson', 'IT', 'In Progress', DATEADD(DAY, -10, GETDATE()), DATEADD(DAY, -1, GETDATE()), GETDATE()),
('VULN003', 'OpenVAS', DATEADD(DAY, -2, GETDATE()), 'DC01.corp.local', '10.1.1.10', 'CVE-2023-21554', 7.8, 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 'High', 'Windows Common Log File System Driver Elevation of Privilege', 'Windows Common Log File System Driver contains an elevation of privilege vulnerability', 'Install Windows security updates', 445, 'SMB', 'Windows Server 2019', 'John Smith', 'IT', 'Open', DATEADD(DAY, -15, GETDATE()), DATEADD(DAY, -2, GETDATE()), GETDATE()),
('VULN004', 'Qualys', DATEADD(DAY, -1, GETDATE()), 'EX01.corp.local', '10.1.1.20', 'CVE-2023-23397', 9.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Critical', 'Microsoft Outlook Elevation of Privilege', 'Microsoft Outlook is vulnerable to elevation of privilege attacks via specially crafted emails', 'Update Microsoft Outlook to latest version', 25, 'SMTP', 'Windows Server 2019', 'Jane Doe', 'IT', 'Fixed', DATEADD(DAY, -8, GETDATE()), DATEADD(DAY, -1, GETDATE()), GETDATE()),
('VULN005', 'Nessus', DATEADD(DAY, -3, GETDATE()), 'CEO-WS01', '10.2.1.100', 'CVE-2023-36049', 6.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H', 'Medium', '.NET Denial of Service Vulnerability', '.NET Framework is vulnerable to denial of service attacks', 'Update .NET Framework', 80, 'HTTP', 'Windows 11 Pro', 'CEO Office', 'Executive', 'Open', DATEADD(DAY, -12, GETDATE()), DATEADD(DAY, -3, GETDATE()), GETDATE()),
('VULN006', 'Rapid7', DATEADD(DAY, -1, GETDATE()), 'FIN-WS01', '10.2.3.102', 'CVE-2023-38831', 8.8, 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 'High', 'WinRAR Code Execution Vulnerability', 'WinRAR is vulnerable to code execution when processing specially crafted archives', 'Update WinRAR to version 6.23 or later', 0, 'Application', 'Windows 11 Pro', 'Tom Anderson', 'Finance', 'In Progress', DATEADD(DAY, -6, GETDATE()), DATEADD(DAY, -1, GETDATE()), GETDATE()),
('VULN007', 'Nessus', DATEADD(DAY, -2, GETDATE()), 'DEV-WS01', '10.2.4.103', 'CVE-2023-4863', 8.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', 'High', 'libwebp Heap Buffer Overflow', 'libwebp contains a heap buffer overflow vulnerability in WebP image processing', 'Update libwebp library and applications using it', 0, 'Application', 'macOS Monterey', 'Lisa Chen', 'Engineering', 'Open', DATEADD(DAY, -4, GETDATE()), DATEADD(DAY, -2, GETDATE()), GETDATE()),
('VULN008', 'OpenVAS', DATEADD(DAY, -1, GETDATE()), 'FS01.corp.local', '10.1.1.30', 'CVE-2023-36802', 7.8, 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 'High', 'Microsoft Streaming Service Elevation of Privilege', 'Microsoft Streaming Service contains an elevation of privilege vulnerability', 'Apply Windows security updates', 445, 'SMB', 'Windows Server 2019', 'Mike Davis', 'IT', 'Open', DATEADD(DAY, -7, GETDATE()), DATEADD(DAY, -1, GETDATE()), GETDATE()),
('VULN009', 'Qualys', DATEADD(DAY, -3, GETDATE()), 'HR-WS01', '10.2.2.101', 'CVE-2023-36036', 7.8, 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 'High', 'Windows Cloud Files Mini Filter Driver Elevation of Privilege', 'Windows Cloud Files Mini Filter Driver contains an elevation of privilege vulnerability', 'Install Windows security updates', 0, 'System', 'Windows 11 Pro', 'Sarah Miller', 'Human Resources', 'Fixed', DATEADD(DAY, -9, GETDATE()), DATEADD(DAY, -3, GETDATE()), GETDATE()),
('VULN010', 'Nessus', DATEADD(DAY, -1, GETDATE()), 'MKT-LT01', '10.2.5.104', 'CVE-2023-36033', 6.5, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H', 'Medium', 'Windows DWM Core Library Denial of Service', 'Windows Desktop Window Manager Core Library is vulnerable to denial of service', 'Apply Windows security updates', 0, 'System', 'Windows 11 Pro', 'David Brown', 'Marketing', 'Open', DATEADD(DAY, -11, GETDATE()), DATEADD(DAY, -1, GETDATE()), GETDATE());

-- =============================================
-- Generate Sample Security Incidents
-- =============================================

PRINT 'Generating sample security incidents...';

INSERT INTO staging.SecurityIncidents (
    IncidentID, SourceSystem, IncidentNumber, Title, Description, IncidentType,
    Severity, Priority, Status, AssignedTo, ReportedBy, AffectedSystems,
    BusinessImpact, CreatedDate, DetectedDate, ResolvedDate, ClosedDate,
    ResolutionNotes, LoadDate
) VALUES
('INC001', 'ServiceNow', 'INC0001234', 'Suspected APT29 Activity Detected', 'Multiple security events indicate potential APT29 compromise including C2 communication and lateral movement', 'Advanced Persistent Threat', 'Critical', 'Critical', 'In Progress', 'Security Team', 'SIEM Alert', 'DC01.corp.local, EX01.corp.local', 'Potential data exfiltration and system compromise', DATEADD(DAY, -3, GETDATE()), DATEADD(DAY, -3, GETDATE()), NULL, NULL, NULL, GETDATE()),
('INC002', 'ServiceNow', 'INC0001235', 'Ransomware Activity on Finance Workstation', 'Ransomware detected on finance workstation with file encryption attempts', 'Malware', 'Critical', 'Critical', 'Resolved', 'Security Team', 'EDR Alert', 'FIN-WS01', 'Finance operations temporarily disrupted', DATEADD(DAY, -5, GETDATE()), DATEADD(DAY, -5, GETDATE()), DATEADD(DAY, -4, GETDATE()), DATEADD(DAY, -4, GETDATE()), 'System isolated and restored from backup. Malware removed.', GETDATE()),
('INC003', 'Jira', 'SEC-456', 'Brute Force Attack Against Domain Controller', 'Multiple failed login attempts detected against domain controller from external IP', 'Brute Force Attack', 'High', 'High', 'Closed', 'IT Team', 'Network Monitoring', 'DC01.corp.local', 'Authentication services at risk', DATEADD(DAY, -7, GETDATE()), DATEADD(DAY, -7, GETDATE()), DATEADD(DAY, -6, GETDATE()), DATEADD(DAY, -6, GETDATE()), 'Source IP blocked at firewall. Account lockout policies reviewed.', GETDATE()),
('INC004', 'ServiceNow', 'INC0001236', 'Phishing Email Campaign Detected', 'Multiple users received phishing emails attempting credential theft', 'Phishing', 'Medium', 'High', 'In Progress', 'Security Team', 'Email Security', 'Multiple user workstations', 'Risk of credential compromise', DATEADD(DAY, -2, GETDATE()), DATEADD(DAY, -2, GETDATE()), NULL, NULL, NULL, GETDATE()),
('INC005', 'ServiceNow', 'INC0001237', 'Insider Threat - Unusual Data Access', 'Employee accessing sensitive data outside normal business hours and job function', 'Insider Threat', 'High', 'High', 'Under Investigation', 'HR Security Team', 'DLP Alert', 'SQL01.corp.local', 'Potential data breach', DATEADD(DAY, -1, GETDATE()), DATEADD(DAY, -1, GETDATE()), NULL, NULL, NULL, GETDATE()),
('INC006', 'Jira', 'SEC-457', 'Vulnerability Exploitation Attempt', 'Attempts to exploit CVE-2023-44487 detected on web server', 'Exploitation', 'High', 'High', 'Resolved', 'Security Team', 'IDS Alert', 'WEB01.corp.local', 'Web services availability at risk', DATEADD(DAY, -4, GETDATE()), DATEADD(DAY, -4, GETDATE()), DATEADD(DAY, -3, GETDATE()), DATEADD(DAY, -3, GETDATE()), 'Web server patched and hardened. Attack signatures updated.', GETDATE()),
('INC007', 'ServiceNow', 'INC0001238', 'Suspicious Network Traffic to C2 Server', 'Network traffic detected to known command and control infrastructure', 'Command and Control', 'Critical', 'Critical', 'Open', 'Security Team', 'Network Monitoring', 'Multiple systems', 'Potential system compromise', DATEADD(HOUR, -6, GETDATE()), DATEADD(HOUR, -6, GETDATE()), NULL, NULL, NULL, GETDATE()),
('INC008', 'ServiceNow', 'INC0001239', 'Privilege Escalation Detected', 'Unauthorized privilege escalation detected on CEO workstation', 'Privilege Escalation', 'Critical', 'Critical', 'In Progress', 'Security Team', 'EDR Alert', 'CEO-WS01', 'Executive system compromise', DATEADD(HOUR, -12, GETDATE()), DATEADD(HOUR, -12, GETDATE()), NULL, NULL, NULL, GETDATE());

-- =============================================
-- Generate Sample User Activities
-- =============================================

PRINT 'Generating sample user activities...';

DECLARE @ActivityCounter INT = 1;
SET @CurrentDateTime = DATEADD(DAY, -1, GETDATE());

WHILE @ActivityCounter <= 300
BEGIN
    INSERT INTO staging.UserActivities (
        ActivityID, SourceSystem, Timestamp, UserName, UserDomain, ActivityType,
        Application, SourceIP, DestinationIP, HostName, ResourceAccessed,
        Action, Result, RiskScore, GeoLocation, UserAgent, SessionID, LoadDate
    ) VALUES (
        'ACT' + RIGHT('000000' + CAST(@ActivityCounter AS VARCHAR(6)), 6),
        CASE @ActivityCounter % 4
            WHEN 0 THEN 'Active Directory'
            WHEN 1 THEN 'Office 365'
            WHEN 2 THEN 'VPN'
            ELSE 'Endpoint Protection'
        END,
        @CurrentDateTime,
        CASE @ActivityCounter % 10
            WHEN 0 THEN 'admin'
            WHEN 1 THEN 'jsmith'
            WHEN 2 THEN 'jdoe'
            WHEN 3 THEN 'bwilson'
            WHEN 4 THEN 'ajohnson'
            WHEN 5 THEN 'mdavis'
            WHEN 6 THEN 'smiller'
            WHEN 7 THEN 'tanderson'
            WHEN 8 THEN 'lchen'
            ELSE 'dbrown'
        END,
        'corp.local',
        CASE @ActivityCounter % 8
            WHEN 0 THEN 'Login'
            WHEN 1 THEN 'Logout'
            WHEN 2 THEN 'File Access'
            WHEN 3 THEN 'Email Send'
            WHEN 4 THEN 'Application Launch'
            WHEN 5 THEN 'Network Access'
            WHEN 6 THEN 'Privilege Use'
            ELSE 'Data Export'
        END,
        CASE @ActivityCounter % 6
            WHEN 0 THEN 'Windows Logon'
            WHEN 1 THEN 'Outlook'
            WHEN 2 THEN 'SharePoint'
            WHEN 3 THEN 'SQL Server'
            WHEN 4 THEN 'Web Browser'
            ELSE 'File Explorer'
        END,
        '10.2.' + CAST((1 + @ActivityCounter % 5) AS NVARCHAR(3)) + '.' + CAST((100 + @ActivityCounter % 155) AS NVARCHAR(3)),
        CASE 
            WHEN @ActivityCounter % 8 = 5 THEN '10.1.' + CAST((1 + @ActivityCounter % 3) AS NVARCHAR(3)) + '.' + CAST((10 + @ActivityCounter % 245) AS NVARCHAR(3))
            ELSE NULL
        END,
        CASE @ActivityCounter % 10
            WHEN 0 THEN 'DC01.corp.local'
            WHEN 1 THEN 'EX01.corp.local'
            WHEN 2 THEN 'SQL01.corp.local'
            WHEN 3 THEN 'WEB01.corp.local'
            WHEN 4 THEN 'FS01.corp.local'
            WHEN 5 THEN 'CEO-WS01'
            WHEN 6 THEN 'HR-WS01'
            WHEN 7 THEN 'FIN-WS01'
            WHEN 8 THEN 'DEV-WS01'
            ELSE 'MKT-LT01'
        END,
        CASE @ActivityCounter % 8
            WHEN 0 THEN 'Interactive Logon'
            WHEN 1 THEN 'Network Logon'
            WHEN 2 THEN '\\\\FS01\\Finance\\Sensitive_Data.xlsx'
            WHEN 3 THEN 'Email to external recipient'
            WHEN 4 THEN 'C:\\Program Files\\Application\\app.exe'
            WHEN 5 THEN 'Network share access'
            WHEN 6 THEN 'Administrative privilege use'
            ELSE 'Data export to USB device'
        END,
        CASE @ActivityCounter % 8
            WHEN 0 THEN 'Login'
            WHEN 1 THEN 'Logout'
            WHEN 2 THEN 'Read'
            WHEN 3 THEN 'Send'
            WHEN 4 THEN 'Execute'
            WHEN 5 THEN 'Connect'
            WHEN 6 THEN 'Elevate'
            ELSE 'Export'
        END,
        CASE @ActivityCounter % 10
            WHEN 0 THEN 'Success'
            WHEN 1 THEN 'Success'
            WHEN 2 THEN 'Success'
            WHEN 3 THEN 'Success'
            WHEN 4 THEN 'Success'
            WHEN 5 THEN 'Success'
            WHEN 6 THEN 'Success'
            WHEN 7 THEN 'Failed'
            WHEN 8 THEN 'Failed'
            ELSE 'Success'
        END,
        CASE 
            WHEN @ActivityCounter % 50 = 0 THEN 85.5 -- High risk
            WHEN @ActivityCounter % 25 = 0 THEN 72.3 -- Medium-high risk
            WHEN @ActivityCounter % 10 = 0 THEN 45.8 -- Medium risk
            ELSE 15.2 -- Low risk
        END,
        'Internal',
        CASE @ActivityCounter % 3
            WHEN 0 THEN 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            WHEN 1 THEN 'Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0)'
            ELSE 'Windows-Security-Center-Service'
        END,
        'SES' + RIGHT('000000' + CAST((@ActivityCounter / 10) + 1 AS VARCHAR(6)), 6),
        GETDATE()
    );
    
    SET @ActivityCounter = @ActivityCounter + 1;
    SET @CurrentDateTime = DATEADD(MINUTE, 2 + (@ActivityCounter % 15), @CurrentDateTime);
    
    -- Reset to current time if we've gone too far into the future
    IF @CurrentDateTime > GETDATE()
        SET @CurrentDateTime = DATEADD(MINUTE, -(@ActivityCounter % 120), GETDATE());
END

PRINT 'Sample data generation completed successfully!';
PRINT 'Generated:';
PRINT '- 15 Assets (servers, workstations, network devices)';
PRINT '- 10 Threat Intelligence IOCs';
PRINT '- 500 Security Events';
PRINT '- 200 Network Traffic Records';
PRINT '- 10 Vulnerabilities';
PRINT '- 8 Security Incidents';
PRINT '- 300 User Activities';
PRINT '- Date dimension (2023-2026)';
PRINT '- Time dimension (24 hours)';
GO