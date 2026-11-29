namespace Upline.Security.Detection.Contracts;

/// <summary>Verdict d'un moteur ou du moteur central.</summary>
public enum DetectionStatus
{
    /// <summary>Aucun indicateur trouvé par un moteur ayant terminé son analyse.</summary>
    Clean = 0,

    /// <summary>Indicateurs suspects, pas une preuve.</summary>
    Suspicious = 1,

    /// <summary>Détection confirmée.</summary>
    Detected = 2,

    /// <summary>Analyse incomplète : ne permet jamais de conclure qu'un fichier est propre.</summary>
    Inconclusive = 3,

    /// <summary>Le moteur a échoué.</summary>
    Error = 4,
}

public enum ThreatSeverity
{
    Unknown = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

public enum ThreatCategory
{
    Unknown = 0,
    Virus = 1,
    Trojan = 2,
    Worm = 3,
    Ransomware = 4,
    Spyware = 5,
    Adware = 6,
    PotentiallyUnwantedApplication = 7,
    Exploit = 8,
    Backdoor = 9,
    Rootkit = 10,
    TestFile = 11,
}
