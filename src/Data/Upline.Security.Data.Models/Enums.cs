namespace Upline.Security.Data.Models;

public enum ScanTrigger { Manual = 0, Scheduled = 1, Realtime = 2 }

public enum ScanTargetKind { File = 0, Directory = 1, Drive = 2 }

public enum ExclusionKind { Path = 0, Extension = 1, Process = 2, Sha256 = 3 }

public enum ExclusionScope { All = 0, Scan = 1, Realtime = 2 }

public enum ScheduledTaskType { Scan = 0, Update = 1 }

public enum ThreatSource { Scan = 0, Realtime = 1, Amsi = 2, Ransomware = 3 }

public enum ThreatAction { None = 0, Quarantined = 1, Ignored = 2, Restored = 3, Deleted = 4 }

public enum QuarantineActionType { Isolate = 0, Restore = 1, Delete = 2, VerifyIntegrity = 3 }

public enum OperationResult { Succeeded = 0, Failed = 1 }

public enum VerificationStep { Manifest = 0, Signature = 1, Hash = 2, Compatibility = 3, Installation = 4, Health = 5, Rollback = 6, Availability = 7, Download = 8, Validation = 9 }
