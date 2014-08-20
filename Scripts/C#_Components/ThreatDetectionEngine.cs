using System;
using System.Data;
using System.Data.SqlClient;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Microsoft.SqlServer.Dts.Pipeline.Wrapper;
using Microsoft.SqlServer.Dts.Runtime.Wrapper;

namespace CybersecurityIntelligence.Components
{
    /// <summary>
    /// Advanced Threat Detection Engine for Cybersecurity Intelligence SSIS Platform
    /// Real-time threat analysis, incident correlation, and security event processing
    /// </summary>
    public class ThreatDetectionEngine : IDTSComponentMetaData100
    {
        private IDTSComponentMetaData100 componentMetaData;
        private IDTSVirtualInput100 virtualInput;
        private IDTSOutput100 output;

        public ThreatDetectionEngine()
        {
            // Initialize component
        }

        /// <summary>
        /// Real-time Security Event Analyzer
        /// </summary>
        public class SecurityEventAnalyzer
        {
            private readonly string connectionString;
            private readonly double threatThreshold = 75.0; // Risk score threshold

            public SecurityEventAnalyzer(string connString)
            {
                connectionString = connString;
            }

            public ThreatAnalysisResult AnalyzeSecurityEvent(SecurityEvent securityEvent)
            {
                var result = new ThreatAnalysisResult
                {
                    Event = securityEvent,
                    AnalysisTimestamp = DateTime.Now,
                    ThreatIndicators = new List<ThreatIndicator>(),
                    RiskScore = 0,
                    ThreatLevel = ThreatLevel.Low,
                    RecommendedActions = new List<string>()
                };

                try
                {
                    using (var connection = new SqlConnection(connectionString))
                    {
                        connection.Open();
                        
                        // Analyze various threat indicators
                        AnalyzeIPReputation(connection, securityEvent, result);
                        AnalyzeAnomalousActivity(connection, securityEvent, result);
                        AnalyzeAttackPatterns(connection, securityEvent, result);
                        AnalyzeUserBehavior(connection, securityEvent, result);
                        AnalyzeNetworkTraffic(connection, securityEvent, result);
                        AnalyzeFileIntegrity(connection, securityEvent, result);
                        
                        // Calculate overall threat score
                        CalculateOverallThreatScore(result);
                        
                        // Determine threat level and actions
                        DetermineThreatLevelAndActions(result);
                        
                        // Log analysis for machine learning
                        LogThreatAnalysis(connection, result);
                    }
                }
                catch (Exception ex)
                {
                    result.ErrorMessage = ex.Message;
                    result.ThreatLevel = ThreatLevel.Unknown;
                }

                return result;
            }

            private void AnalyzeIPReputation(SqlConnection connection, SecurityEvent securityEvent, ThreatAnalysisResult result)
            {
                if (string.IsNullOrEmpty(securityEvent.SourceIP)) return;

                var query = @"
                    SELECT 
                        tr.ReputationScore,
                        tr.ThreatCategory,
                        tr.LastSeen,
                        tr.MaliciousActivity,
                        COUNT(se.EventID) as RecentIncidents
                    FROM Security.Threat_Intelligence tr
                    LEFT JOIN Security.Security_Events se ON tr.IOC_Value = se.SourceIP
                        AND se.EventTimestamp >= DATEADD(HOUR, -24, GETDATE())
                    WHERE tr.IOC_Type = 'IP' 
                      AND tr.IOC_Value = @SourceIP
                    GROUP BY tr.ReputationScore, tr.ThreatCategory, tr.LastSeen, tr.MaliciousActivity";

                using (var command = new SqlCommand(query, connection))
                {
                    command.Parameters.AddWithValue("@SourceIP", securityEvent.SourceIP);
                    
                    using (var reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            var reputationScore = reader.IsDBNull("ReputationScore") ? 0 : reader.GetDouble("ReputationScore");
                            var threatCategory = reader.IsDBNull("ThreatCategory") ? "Unknown" : reader.GetString("ThreatCategory");
                            var recentIncidents = reader.GetInt32("RecentIncidents");
                            var maliciousActivity = reader.IsDBNull("MaliciousActivity") ? false : reader.GetBoolean("MaliciousActivity");

                            if (reputationScore > 70 || maliciousActivity)
                            {
                                result.ThreatIndicators.Add(new ThreatIndicator
                                {
                                    IndicatorType = ThreatIndicatorType.MaliciousIP,
                                    Description = $"Source IP {securityEvent.SourceIP} has reputation score {reputationScore:F1} and category {threatCategory}",
                                    RiskScore = Math.Min(50, reputationScore),
                                    Severity = reputationScore > 90 ? ThreatSeverity.Critical : 
                                              reputationScore > 80 ? ThreatSeverity.High : ThreatSeverity.Medium,
                                    Evidence = $"Reputation: {reputationScore:F1}, Category: {threatCategory}, Recent incidents: {recentIncidents}"
                                });
                            }

                            if (recentIncidents > 5)
                            {
                                result.ThreatIndicators.Add(new ThreatIndicator
                                {
                                    IndicatorType = ThreatIndicatorType.RepeatedAttacks,
                                    Description = $"Source IP has {recentIncidents} incidents in last 24 hours",
                                    RiskScore = Math.Min(30, recentIncidents * 3),
                                    Severity = recentIncidents > 20 ? ThreatSeverity.High : ThreatSeverity.Medium,
                                    Evidence = $"Incident count: {recentIncidents} in 24h"
                                });
                            }
                        }
                    }
                }
            }

            private void AnalyzeAnomalousActivity(SqlConnection connection, SecurityEvent securityEvent, ThreatAnalysisResult result)
            {
                // Check for unusual login times
                if (securityEvent.EventType.Contains("Login") || securityEvent.EventType.Contains("Authentication"))
                {
                    var hour = securityEvent.EventTimestamp.Hour;
                    var dayOfWeek = securityEvent.EventTimestamp.DayOfWeek;

                    // Check if login is outside normal business hours
                    if (hour < 6 || hour > 22 || dayOfWeek == DayOfWeek.Saturday || dayOfWeek == DayOfWeek.Sunday)
                    {
                        result.ThreatIndicators.Add(new ThreatIndicator
                        {
                            IndicatorType = ThreatIndicatorType.AnomalousTime,
                            Description = $"Login attempt outside normal hours: {securityEvent.EventTimestamp:yyyy-MM-dd HH:mm}",
                            RiskScore = 15,
                            Severity = ThreatSeverity.Low,
                            Evidence = $"Time: {hour:D2}:00, Day: {dayOfWeek}"
                        });
                    }
                }

                // Check for multiple failed login attempts
                var query = @"
                    SELECT COUNT(*) as FailedAttempts
                    FROM Security.Security_Events 
                    WHERE SourceIP = @SourceIP 
                      AND EventType LIKE '%Failed%Login%'
                      AND EventTimestamp >= DATEADD(MINUTE, -30, GETDATE())";

                using (var command = new SqlCommand(query, connection))
                {
                    command.Parameters.AddWithValue("@SourceIP", securityEvent.SourceIP ?? "");
                    
                    var failedAttempts = (int)command.ExecuteScalar();
                    
                    if (failedAttempts >= 5)
                    {
                        result.ThreatIndicators.Add(new ThreatIndicator
                        {
                            IndicatorType = ThreatIndicatorType.BruteForce,
                            Description = $"Multiple failed login attempts: {failedAttempts} in last 30 minutes",
                            RiskScore = Math.Min(40, failedAttempts * 5),
                            Severity = failedAttempts > 15 ? ThreatSeverity.High : ThreatSeverity.Medium,
                            Evidence = $"Failed attempts: {failedAttempts} in 30min from {securityEvent.SourceIP}"
                        });
                    }
                }
            }

            private void AnalyzeAttackPatterns(SqlConnection connection, SecurityEvent securityEvent, ThreatAnalysisResult result)
            {
                // Check for known attack signatures
                var attackPatterns = new Dictionary<string, int>
                {
                    { "SQL Injection", 35 },
                    { "XSS", 25 },
                    { "Command Injection", 40 },
                    { "Directory Traversal", 30 },
                    { "Buffer Overflow", 45 },
                    { "Privilege Escalation", 50 },
                    { "Malware", 60 },
                    { "Ransomware", 80 },
                    { "Data Exfiltration", 70 }
                };

                foreach (var pattern in attackPatterns)
                {
                    if (securityEvent.EventDescription?.Contains(pattern.Key, StringComparison.OrdinalIgnoreCase) == true ||
                        securityEvent.EventType?.Contains(pattern.Key, StringComparison.OrdinalIgnoreCase) == true)
                    {
                        result.ThreatIndicators.Add(new ThreatIndicator
                        {
                            IndicatorType = ThreatIndicatorType.KnownAttackPattern,
                            Description = $"Detected {pattern.Key} attack pattern",
                            RiskScore = pattern.Value,
                            Severity = pattern.Value > 60 ? ThreatSeverity.Critical :
                                      pattern.Value > 40 ? ThreatSeverity.High :
                                      pattern.Value > 25 ? ThreatSeverity.Medium : ThreatSeverity.Low,
                            Evidence = $"Pattern: {pattern.Key} in event description"
                        });
                    }
                }

                // Check for suspicious file operations
                if (securityEvent.EventType?.Contains("File") == true)
                {
                    var suspiciousExtensions = new[] { ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".scr" };
                    var suspiciousDirectories = new[] { "system32", "temp", "appdata", "programdata" };

                    foreach (var ext in suspiciousExtensions)
                    {
                        if (securityEvent.EventDescription?.Contains(ext, StringComparison.OrdinalIgnoreCase) == true)
                        {
                            result.ThreatIndicators.Add(new ThreatIndicator
                            {
                                IndicatorType = ThreatIndicatorType.SuspiciousFile,
                                Description = $"Suspicious file operation with {ext} extension",
                                RiskScore = 20,
                                Severity = ThreatSeverity.Medium,
                                Evidence = $"File extension: {ext}"
                            });
                            break;
                        }
                    }

                    foreach (var dir in suspiciousDirectories)
                    {
                        if (securityEvent.EventDescription?.Contains(dir, StringComparison.OrdinalIgnoreCase) == true)
                        {
                            result.ThreatIndicators.Add(new ThreatIndicator
                            {
                                IndicatorType = ThreatIndicatorType.SuspiciousLocation,
                                Description = $"File operation in sensitive directory: {dir}",
                                RiskScore = 25,
                                Severity = ThreatSeverity.Medium,
                                Evidence = $"Directory: {dir}"
                            });
                            break;
                        }
                    }
                }
            }

            private void AnalyzeUserBehavior(SqlConnection connection, SecurityEvent securityEvent, ThreatAnalysisResult result)
            {
                if (string.IsNullOrEmpty(securityEvent.UserID)) return;

                // Check for privilege escalation
                var query = @"
                    SELECT 
                        COUNT(*) as PrivilegeChanges,
                        MAX(se.EventTimestamp) as LastPrivilegeChange
                    FROM Security.Security_Events se
                    WHERE se.UserID = @UserID 
                      AND se.EventType LIKE '%Privilege%'
                      AND se.EventTimestamp >= DATEADD(HOUR, -24, GETDATE())";

                using (var command = new SqlCommand(query, connection))
                {
                    command.Parameters.AddWithValue("@UserID", securityEvent.UserID);
                    
                    using (var reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            var privilegeChanges = reader.GetInt32("PrivilegeChanges");
                            
                            if (privilegeChanges > 3)
                            {
                                result.ThreatIndicators.Add(new ThreatIndicator
                                {
                                    IndicatorType = ThreatIndicatorType.PrivilegeEscalation,
                                    Description = $"Multiple privilege changes for user {securityEvent.UserID}: {privilegeChanges} in 24h",
                                    RiskScore = Math.Min(35, privilegeChanges * 8),
                                    Severity = privilegeChanges > 5 ? ThreatSeverity.High : ThreatSeverity.Medium,
                                    Evidence = $"Privilege changes: {privilegeChanges} in 24h"
                                });
                            }
                        }
                    }
                }

                // Check for unusual data access patterns
                var dataAccessQuery = @"
                    SELECT 
                        COUNT(DISTINCT se.ResourceAccessed) as UniqueResources,
                        COUNT(*) as TotalAccess
                    FROM Security.Security_Events se
                    WHERE se.UserID = @UserID 
                      AND se.EventType LIKE '%Access%'
                      AND se.EventTimestamp >= DATEADD(HOUR, -1, GETDATE())";

                using (var command = new SqlCommand(dataAccessQuery, connection))
                {
                    command.Parameters.AddWithValue("@UserID", securityEvent.UserID);
                    
                    using (var reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            var uniqueResources = reader.GetInt32("UniqueResources");
                            var totalAccess = reader.GetInt32("TotalAccess");
                            
                            if (uniqueResources > 20 || totalAccess > 100)
                            {
                                result.ThreatIndicators.Add(new ThreatIndicator
                                {
                                    IndicatorType = ThreatIndicatorType.DataExfiltration,
                                    Description = $"Unusual data access pattern: {uniqueResources} unique resources, {totalAccess} total accesses in 1h",
                                    RiskScore = Math.Min(45, (uniqueResources * 2) + (totalAccess / 10)),
                                    Severity = (uniqueResources > 50 || totalAccess > 200) ? ThreatSeverity.High : ThreatSeverity.Medium,
                                    Evidence = $"Resources: {uniqueResources}, Accesses: {totalAccess} in 1h"
                                });
                            }
                        }
                    }
                }
            }

            private void AnalyzeNetworkTraffic(SqlConnection connection, SecurityEvent securityEvent, ThreatAnalysisResult result)
            {
                // Check for unusual network connections
                if (!string.IsNullOrEmpty(securityEvent.DestinationIP))
                {
                    // Check if destination IP is in known malicious ranges
                    var maliciousRanges = new[]
                    {
                        "10.0.0.0/8",     // Private ranges used maliciously
                        "172.16.0.0/12",
                        "192.168.0.0/16"
                    };

                    // Check for connections to suspicious ports
                    var suspiciousPorts = new[] { 4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337 };
                    
                    if (securityEvent.DestinationPort.HasValue && suspiciousPorts.Contains(securityEvent.DestinationPort.Value))
                    {
                        result.ThreatIndicators.Add(new ThreatIndicator
                        {
                            IndicatorType = ThreatIndicatorType.SuspiciousNetwork,
                            Description = $"Connection to suspicious port {securityEvent.DestinationPort.Value}",
                            RiskScore = 30,
                            Severity = ThreatSeverity.Medium,
                            Evidence = $"Destination: {securityEvent.DestinationIP}:{securityEvent.DestinationPort.Value}"
                        });
                    }
                }

                // Check for unusual data transfer volumes
                if (securityEvent.DataTransferred.HasValue && securityEvent.DataTransferred.Value > 100 * 1024 * 1024) // 100MB
                {
                    result.ThreatIndicators.Add(new ThreatIndicator
                    {
                        IndicatorType = ThreatIndicatorType.LargeDataTransfer,
                        Description = $"Large data transfer: {securityEvent.DataTransferred.Value / (1024 * 1024):F1} MB",
                        RiskScore = Math.Min(40, (int)(securityEvent.DataTransferred.Value / (10 * 1024 * 1024))),
                        Severity = securityEvent.DataTransferred.Value > 1024 * 1024 * 1024 ? ThreatSeverity.High : ThreatSeverity.Medium,
                        Evidence = $"Data transferred: {securityEvent.DataTransferred.Value / (1024 * 1024):F1} MB"
                    });
                }
            }

            private void AnalyzeFileIntegrity(SqlConnection connection, SecurityEvent securityEvent, ThreatAnalysisResult result)
            {
                if (securityEvent.EventType?.Contains("File") != true) return;

                // Check for modifications to critical system files
                var criticalPaths = new[]
                {
                    "system32", "boot", "windows", "program files", "registry",
                    "/etc/", "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"
                };

                foreach (var path in criticalPaths)
                {
                    if (securityEvent.EventDescription?.Contains(path, StringComparison.OrdinalIgnoreCase) == true)
                    {
                        result.ThreatIndicators.Add(new ThreatIndicator
                        {
                            IndicatorType = ThreatIndicatorType.SystemFileModification,
                            Description = $"Modification to critical system path: {path}",
                            RiskScore = 35,
                            Severity = ThreatSeverity.High,
                            Evidence = $"Critical path: {path}"
                        });
                        break;
                    }
                }

                // Check for file hash mismatches (if available)
                if (!string.IsNullOrEmpty(securityEvent.FileHash))
                {
                    var query = @"
                        SELECT KnownMalicious 
                        FROM Security.File_Hashes 
                        WHERE FileHash = @FileHash";

                    using (var command = new SqlCommand(query, connection))
                    {
                        command.Parameters.AddWithValue("@FileHash", securityEvent.FileHash);
                        
                        var knownMalicious = command.ExecuteScalar() as bool?;
                        
                        if (knownMalicious == true)
                        {
                            result.ThreatIndicators.Add(new ThreatIndicator
                            {
                                IndicatorType = ThreatIndicatorType.MaliciousFile,
                                Description = $"File hash matches known malicious signature",
                                RiskScore = 60,
                                Severity = ThreatSeverity.Critical,
                                Evidence = $"Hash: {securityEvent.FileHash}"
                            });
                        }
                    }
                }
            }

            private void CalculateOverallThreatScore(ThreatAnalysisResult result)
            {
                // Calculate weighted threat score
                var totalScore = result.ThreatIndicators.Sum(ti => ti.RiskScore);
                
                // Apply severity multipliers
                var criticalMultiplier = result.ThreatIndicators.Count(ti => ti.Severity == ThreatSeverity.Critical) * 0.3;
                var highMultiplier = result.ThreatIndicators.Count(ti => ti.Severity == ThreatSeverity.High) * 0.2;
                var mediumMultiplier = result.ThreatIndicators.Count(ti => ti.Severity == ThreatSeverity.Medium) * 0.1;
                
                result.RiskScore = Math.Min(100, totalScore * (1 + criticalMultiplier + highMultiplier + mediumMultiplier));
            }

            private void DetermineThreatLevelAndActions(ThreatAnalysisResult result)
            {
                if (result.RiskScore >= 90)
                {
                    result.ThreatLevel = ThreatLevel.Critical;
                    result.RecommendedActions.AddRange(new[]
                    {
                        "Immediately isolate affected systems",
                        "Activate incident response team",
                        "Block source IP addresses",
                        "Preserve forensic evidence",
                        "Notify security management"
                    });
                }
                else if (result.RiskScore >= threatThreshold)
                {
                    result.ThreatLevel = ThreatLevel.High;
                    result.RecommendedActions.AddRange(new[]
                    {
                        "Investigate immediately",
                        "Monitor affected systems closely",
                        "Consider blocking suspicious IPs",
                        "Review user access permissions",
                        "Document incident details"
                    });
                }
                else if (result.RiskScore >= 50)
                {
                    result.ThreatLevel = ThreatLevel.Medium;
                    result.RecommendedActions.AddRange(new[]
                    {
                        "Schedule investigation within 4 hours",
                        "Increase monitoring on affected systems",
                        "Review security logs",
                        "Validate user activities"
                    });
                }
                else if (result.RiskScore >= 25)
                {
                    result.ThreatLevel = ThreatLevel.Low;
                    result.RecommendedActions.AddRange(new[]
                    {
                        "Log for trend analysis",
                        "Schedule routine review",
                        "Monitor for pattern escalation"
                    });
                }
                else
                {
                    result.ThreatLevel = ThreatLevel.Informational;
                    result.RecommendedActions.Add("Log for baseline analysis");
                }
            }

            private void LogThreatAnalysis(SqlConnection connection, ThreatAnalysisResult result)
            {
                var query = @"
                    INSERT INTO Security.Threat_Analysis_Log 
                    (EventID, ThreatScore, ThreatLevel, IndicatorCount, AnalysisTimestamp, RecommendedActions)
                    VALUES (@EventID, @ThreatScore, @ThreatLevel, @IndicatorCount, @AnalysisTimestamp, @RecommendedActions)";

                using (var command = new SqlCommand(query, connection))
                {
                    command.Parameters.AddWithValue("@EventID", result.Event.EventID);
                    command.Parameters.AddWithValue("@ThreatScore", result.RiskScore);
                    command.Parameters.AddWithValue("@ThreatLevel", result.ThreatLevel.ToString());
                    command.Parameters.AddWithValue("@IndicatorCount", result.ThreatIndicators.Count);
                    command.Parameters.AddWithValue("@AnalysisTimestamp", result.AnalysisTimestamp);
                    command.Parameters.AddWithValue("@RecommendedActions", string.Join("; ", result.RecommendedActions));
                    
                    command.ExecuteNonQuery();
                }
            }
        }

        /// <summary>
        /// Incident Correlation Engine for connecting related security events
        /// </summary>
        public class IncidentCorrelationEngine
        {
            private readonly string connectionString;

            public IncidentCorrelationEngine(string connString)
            {
                connectionString = connString;
            }

            public List<CorrelatedIncident> CorrelateIncidents(DateTime analysisTime, int lookbackHours = 24)
            {
                var correlatedIncidents = new List<CorrelatedIncident>();

                try
                {
                    using (var connection = new SqlConnection(connectionString))
                    {
                        connection.Open();
                        
                        // Correlate by source IP
                        correlatedIncidents.AddRange(CorrelateBySourceIP(connection, analysisTime, lookbackHours));
                        
                        // Correlate by user ID
                        correlatedIncidents.AddRange(CorrelateByUserID(connection, analysisTime, lookbackHours));
                        
                        // Correlate by attack pattern
                        correlatedIncidents.AddRange(CorrelateByAttackPattern(connection, analysisTime, lookbackHours));
                        
                        // Correlate by time proximity
                        correlatedIncidents.AddRange(CorrelateByTimeProximity(connection, analysisTime, lookbackHours));
                    }
                }
                catch (Exception ex)
                {
                    // Log error
                }

                return correlatedIncidents.GroupBy(ci => ci.CorrelationKey)
                                        .Select(g => g.OrderByDescending(ci => ci.CorrelationScore).First())
                                        .ToList();
            }

            private List<CorrelatedIncident> CorrelateBySourceIP(SqlConnection connection, DateTime analysisTime, int lookbackHours)
            {
                var incidents = new List<CorrelatedIncident>();

                var query = @"
                    SELECT 
                        se.SourceIP,
                        COUNT(*) as EventCount,
                        COUNT(DISTINCT se.EventType) as UniqueEventTypes,
                        MIN(se.EventTimestamp) as FirstEvent,
                        MAX(se.EventTimestamp) as LastEvent,
                        STRING_AGG(DISTINCT se.EventType, ', ') as EventTypes
                    FROM Security.Security_Events se
                    WHERE se.SourceIP IS NOT NULL
                      AND se.EventTimestamp >= @StartTime
                      AND se.EventTimestamp <= @EndTime
                    GROUP BY se.SourceIP
                    HAVING COUNT(*) >= 5";

                using (var command = new SqlCommand(query, connection))
                {
                    command.Parameters.AddWithValue("@StartTime", analysisTime.AddHours(-lookbackHours));
                    command.Parameters.AddWithValue("@EndTime", analysisTime);

                    using (var reader = command.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            var sourceIP = reader.GetString("SourceIP");
                            var eventCount = reader.GetInt32("EventCount");
                            var uniqueEventTypes = reader.GetInt32("UniqueEventTypes");
                            var eventTypes = reader.GetString("EventTypes");

                            var correlationScore = CalculateIPCorrelationScore(eventCount, uniqueEventTypes);

                            if (correlationScore >= 60)
                            {
                                incidents.Add(new CorrelatedIncident
                                {
                                    CorrelationKey = $"IP_{sourceIP}",
                                    CorrelationType = CorrelationType.SourceIP,
                                    CorrelationValue = sourceIP,
                                    EventCount = eventCount,
                                    CorrelationScore = correlationScore,
                                    Description = $"Multiple events from IP {sourceIP}: {eventCount} events, {uniqueEventTypes} types",
                                    EventTypes = eventTypes,
                                    FirstEventTime = reader.GetDateTime("FirstEvent"),
                                    LastEventTime = reader.GetDateTime("LastEvent")
                                });
                            }
                        }
                    }
                }

                return incidents;
            }

            private List<CorrelatedIncident> CorrelateByUserID(SqlConnection connection, DateTime analysisTime, int lookbackHours)
            {
                var incidents = new List<CorrelatedIncident>();

                var query = @"
                    SELECT 
                        se.UserID,
                        COUNT(*) as EventCount,
                        COUNT(DISTINCT se.SourceIP) as UniqueIPs,
                        COUNT(DISTINCT se.EventType) as UniqueEventTypes,
                        MIN(se.EventTimestamp) as FirstEvent,
                        MAX(se.EventTimestamp) as LastEvent,
                        STRING_AGG(DISTINCT se.EventType, ', ') as EventTypes
                    FROM Security.Security_Events se
                    WHERE se.UserID IS NOT NULL
                      AND se.EventTimestamp >= @StartTime
                      AND se.EventTimestamp <= @EndTime
                    GROUP BY se.UserID
                    HAVING COUNT(*) >= 10 OR COUNT(DISTINCT se.SourceIP) >= 3";

                using (var command = new SqlCommand(query, connection))
                {
                    command.Parameters.AddWithValue("@StartTime", analysisTime.AddHours(-lookbackHours));
                    command.Parameters.AddWithValue("@EndTime", analysisTime);

                    using (var reader = command.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            var userID = reader.GetString("UserID");
                            var eventCount = reader.GetInt32("EventCount");
                            var uniqueIPs = reader.GetInt32("UniqueIPs");
                            var uniqueEventTypes = reader.GetInt32("UniqueEventTypes");
                            var eventTypes = reader.GetString("EventTypes");

                            var correlationScore = CalculateUserCorrelationScore(eventCount, uniqueIPs, uniqueEventTypes);

                            if (correlationScore >= 50)
                            {
                                incidents.Add(new CorrelatedIncident
                                {
                                    CorrelationKey = $"USER_{userID}",
                                    CorrelationType = CorrelationType.UserID,
                                    CorrelationValue = userID,
                                    EventCount = eventCount,
                                    CorrelationScore = correlationScore,
                                    Description = $"Suspicious user activity for {userID}: {eventCount} events from {uniqueIPs} IPs",
                                    EventTypes = eventTypes,
                                    FirstEventTime = reader.GetDateTime("FirstEvent"),
                                    LastEventTime = reader.GetDateTime("LastEvent")
                                });
                            }
                        }
                    }
                }

                return incidents;
            }

            private List<CorrelatedIncident> CorrelateByAttackPattern(SqlConnection connection, DateTime analysisTime, int lookbackHours)
            {
                var incidents = new List<CorrelatedIncident>();

                var attackPatterns = new[]
                {
                    "SQL Injection", "XSS", "Command Injection", "Directory Traversal",
                    "Buffer Overflow", "Privilege Escalation", "Malware", "Ransomware"
                };

                foreach (var pattern in attackPatterns)
                {
                    var query = @"
                        SELECT 
                            COUNT(*) as EventCount,
                            COUNT(DISTINCT se.SourceIP) as UniqueIPs,
                            COUNT(DISTINCT se.UserID) as UniqueUsers,
                            MIN(se.EventTimestamp) as FirstEvent,
                            MAX(se.EventTimestamp) as LastEvent
                        FROM Security.Security_Events se
                        WHERE (se.EventType LIKE @Pattern OR se.EventDescription LIKE @Pattern)
                          AND se.EventTimestamp >= @StartTime
                          AND se.EventTimestamp <= @EndTime";

                    using (var command = new SqlCommand(query, connection))
                    {
                        command.Parameters.AddWithValue("@Pattern", $"%{pattern}%");
                        command.Parameters.AddWithValue("@StartTime", analysisTime.AddHours(-lookbackHours));
                        command.Parameters.AddWithValue("@EndTime", analysisTime);

                        using (var reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                var eventCount = reader.GetInt32("EventCount");
                                var uniqueIPs = reader.GetInt32("UniqueIPs");
                                var uniqueUsers = reader.GetInt32("UniqueUsers");

                                if (eventCount >= 3)
                                {
                                    var correlationScore = CalculatePatternCorrelationScore(eventCount, uniqueIPs, uniqueUsers);

                                    incidents.Add(new CorrelatedIncident
                                    {
                                        CorrelationKey = $"PATTERN_{pattern.Replace(" ", "_")}",
                                        CorrelationType = CorrelationType.AttackPattern,
                                        CorrelationValue = pattern,
                                        EventCount = eventCount,
                                        CorrelationScore = correlationScore,
                                        Description = $"Coordinated {pattern} attack: {eventCount} events from {uniqueIPs} IPs",
                                        EventTypes = pattern,
                                        FirstEventTime = reader.GetDateTime("FirstEvent"),
                                        LastEventTime = reader.GetDateTime("LastEvent")
                                    });
                                }
                            }
                        }
                    }
                }

                return incidents;
            }

            private List<CorrelatedIncident> CorrelateByTimeProximity(SqlConnection connection, DateTime analysisTime, int lookbackHours)
            {
                var incidents = new List<CorrelatedIncident>();

                // Look for clusters of high-severity events within short time windows
                var query = @"
                    WITH EventClusters AS (
                        SELECT 
                            DATEADD(MINUTE, (DATEDIFF(MINUTE, '1900-01-01', se.EventTimestamp) / 5) * 5, '1900-01-01') as TimeWindow,
                            COUNT(*) as EventCount,
                            COUNT(DISTINCT se.SourceIP) as UniqueIPs,
                            COUNT(DISTINCT se.EventType) as UniqueEventTypes,
                            STRING_AGG(DISTINCT se.EventType, ', ') as EventTypes
                        FROM Security.Security_Events se
                        WHERE se.EventTimestamp >= @StartTime
                          AND se.EventTimestamp <= @EndTime
                          AND se.Severity IN ('High', 'Critical')
                        GROUP BY DATEADD(MINUTE, (DATEDIFF(MINUTE, '1900-01-01', se.EventTimestamp) / 5) * 5, '1900-01-01')
                        HAVING COUNT(*) >= 5
                    )
                    SELECT * FROM EventClusters ORDER BY EventCount DESC";

                using (var command = new SqlCommand(query, connection))
                {
                    command.Parameters.AddWithValue("@StartTime", analysisTime.AddHours(-lookbackHours));
                    command.Parameters.AddWithValue("@EndTime", analysisTime);

                    using (var reader = command.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            var timeWindow = reader.GetDateTime("TimeWindow");
                            var eventCount = reader.GetInt32("EventCount");
                            var uniqueIPs = reader.GetInt32("UniqueIPs");
                            var uniqueEventTypes = reader.GetInt32("UniqueEventTypes");
                            var eventTypes = reader.GetString("EventTypes");

                            var correlationScore = CalculateTimeProximityScore(eventCount, uniqueIPs, uniqueEventTypes);

                            incidents.Add(new CorrelatedIncident
                            {
                                CorrelationKey = $"TIME_{timeWindow:yyyyMMddHHmm}",
                                CorrelationType = CorrelationType.TimeProximity,
                                CorrelationValue = timeWindow.ToString("yyyy-MM-dd HH:mm"),
                                EventCount = eventCount,
                                CorrelationScore = correlationScore,
                                Description = $"Event cluster at {timeWindow:yyyy-MM-dd HH:mm}: {eventCount} events from {uniqueIPs} IPs",
                                EventTypes = eventTypes,
                                FirstEventTime = timeWindow,
                                LastEventTime = timeWindow.AddMinutes(5)
                            });
                        }
                    }
                }

                return incidents;
            }

            private double CalculateIPCorrelationScore(int eventCount, int uniqueEventTypes)
            {
                var baseScore = Math.Min(50, eventCount * 2);
                var diversityBonus = Math.Min(30, uniqueEventTypes * 5);
                return baseScore + diversityBonus;
            }

            private double CalculateUserCorrelationScore(int eventCount, int uniqueIPs, int uniqueEventTypes)
            {
                var baseScore = Math.Min(40, eventCount);
                var ipDiversityPenalty = Math.Min(30, uniqueIPs * 10); // Multiple IPs is suspicious
                var eventDiversityBonus = Math.Min(20, uniqueEventTypes * 3);
                return baseScore + ipDiversityPenalty + eventDiversityBonus;
            }

            private double CalculatePatternCorrelationScore(int eventCount, int uniqueIPs, int uniqueUsers)
            {
                var baseScore = Math.Min(60, eventCount * 10);
                var coordinationBonus = Math.Min(25, (uniqueIPs + uniqueUsers) * 2);
                return baseScore + coordinationBonus;
            }

            private double CalculateTimeProximityScore(int eventCount, int uniqueIPs, int uniqueEventTypes)
            {
                var baseScore = Math.Min(50, eventCount * 3);
                var intensityBonus = eventCount > 20 ? 30 : eventCount > 10 ? 20 : 10;
                var diversityBonus = Math.Min(20, (uniqueIPs + uniqueEventTypes) * 2);
                return baseScore + intensityBonus + diversityBonus;
            }
        }
    }

    // Supporting data structures
    public class SecurityEvent
    {
        public long EventID { get; set; }
        public DateTime EventTimestamp { get; set; }
        public string EventType { get; set; }
        public string EventDescription { get; set; }
        public string SourceIP { get; set; }
        public string DestinationIP { get; set; }
        public int? DestinationPort { get; set; }
        public string UserID { get; set; }
        public string Severity { get; set; }
        public string ResourceAccessed { get; set; }
        public string FileHash { get; set; }
        public long? DataTransferred { get; set; }
        public string DeviceID { get; set; }
        public string Location { get; set; }
    }

    public class ThreatAnalysisResult
    {
        public SecurityEvent Event { get; set; }
        public DateTime AnalysisTimestamp { get; set; }
        public List<ThreatIndicator> ThreatIndicators { get; set; }
        public double RiskScore { get; set; }
        public ThreatLevel ThreatLevel { get; set; }
        public List<string> RecommendedActions { get; set; }
        public string ErrorMessage { get; set; }
    }

    public class ThreatIndicator
    {
        public ThreatIndicatorType IndicatorType { get; set; }
        public string Description { get; set; }
        public double RiskScore { get; set; }
        public ThreatSeverity Severity { get; set; }
        public string Evidence { get; set; }
    }

    public class CorrelatedIncident
    {
        public string CorrelationKey { get; set; }
        public CorrelationType CorrelationType { get; set; }
        public string CorrelationValue { get; set; }
        public int EventCount { get; set; }
        public double CorrelationScore { get; set; }
        public string Description { get; set; }
        public string EventTypes { get; set; }
        public DateTime FirstEventTime { get; set; }
        public DateTime LastEventTime { get; set; }
    }

    public enum ThreatLevel
    {
        Informational,
        Low,
        Medium,
        High,
        Critical,
        Unknown
    }

    public enum ThreatSeverity
    {
        Low,
        Medium,
        High,
        Critical
    }

    public enum ThreatIndicatorType
    {
        MaliciousIP,
        RepeatedAttacks,
        AnomalousTime,
        BruteForce,
        KnownAttackPattern,
        SuspiciousFile,
        SuspiciousLocation,
        PrivilegeEscalation,
        DataExfiltration,
        SuspiciousNetwork,
        LargeDataTransfer,
        SystemFileModification,
        MaliciousFile
    }

    public enum CorrelationType
    {
        SourceIP,
        UserID,
        AttackPattern,
        TimeProximity,
        GeographicLocation,
        DeviceFingerprint
    }
}