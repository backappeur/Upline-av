using Upline.Security.Contracts.Licensing;

namespace Upline.Security.Licensing;

/// <summary>Données d'entrée de l'évaluation (licence vérifiée, essai, horloge, poste).</summary>
public sealed record LicenseInputs(
    LicenseClaims? Claims,
    LicenseProblem StoredTokenProblem,
    DateTime? TrialStartedAt,
    DateTime? TrialEndsAt,
    DateTime Now,
    string MachineId,
    bool IsServerOs);

/// <summary>
/// Calcul pur et déterministe de l'état de licence. Toute la politique (essai, échéance, période
/// de grâce, poste, Windows Server) est ici, sans entrée/sortie, pour être testée exhaustivement.
/// </summary>
public static class LicenseEvaluator
{
    /// <summary>Contrôles propres au poste et à la date pour une licence dont la signature est valide.</summary>
    public static LicenseProblem CheckApplicability(LicenseClaims claims, DateTime now, string machineId, bool isServerOs)
    {
        ArgumentNullException.ThrowIfNull(claims);
        if (claims.MachineId is not null && !string.Equals(claims.MachineId, machineId, StringComparison.Ordinal))
        {
            return LicenseProblem.WrongMachine;
        }

        if (isServerOs && !EditionCatalog.Get(claims.Edition).AllowsServer)
        {
            return LicenseProblem.EditionNotAllowedOnServer;
        }

        if (now < claims.NotBefore)
        {
            return LicenseProblem.NotYetValid;
        }

        return now > claims.ExpiresAt.AddDays(EditionCatalog.GraceDays) ? LicenseProblem.Expired : LicenseProblem.None;
    }

    public static LicenseStatusDto Evaluate(LicenseInputs input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var now = input.Now;
        var trial = EvaluateTrial(input);

        if (input.Claims is { } claims)
        {
            var problem = CheckApplicability(claims, now, input.MachineId, input.IsServerOs);
            if (problem == LicenseProblem.None)
            {
                var graceEnds = claims.ExpiresAt.AddDays(EditionCatalog.GraceDays);
                var (state, days) = now <= claims.ExpiresAt
                    ? (DaysUntil(now, claims.ExpiresAt) <= EditionCatalog.ExpiringSoonDays ? LicenseState.ExpiringSoon : LicenseState.Active, DaysUntil(now, claims.ExpiresAt))
                    : (LicenseState.GracePeriod, DaysUntil(now, graceEnds));
                var message = state switch
                {
                    LicenseState.Active => $"Licence {EditionCatalog.NameOf(claims.Edition)} active jusqu'au {claims.ExpiresAt:yyyy-MM-dd}.",
                    LicenseState.ExpiringSoon => $"La licence {EditionCatalog.NameOf(claims.Edition)} expire dans {days} jour(s). Pensez à la renouveler.",
                    _ => $"Licence expirée le {claims.ExpiresAt:yyyy-MM-dd} : période de grâce, encore {days} jour(s) avant le retour à l'édition FREE.",
                };
                return Build(input, state, claims.Edition, claims.Edition, claims, days, trial.Available, LicenseProblem.None, message);
            }

            // Licence non applicable : l'essai éventuel reste valable, sinon édition gratuite.
            var reason = Describe(problem, claims);
            if (trial.State == LicenseState.Trial)
            {
                return Build(input, LicenseState.Trial, trial.Edition, trial.Edition, claims, trial.Days, false, problem, $"{reason} L'essai reste actif.");
            }

            var state2 = problem == LicenseProblem.Expired ? LicenseState.Expired : LicenseState.Invalid;
            return Build(input, state2, claims.Edition, LicenseEdition.Free, claims, null, false, problem, reason + " Édition FREE appliquée.");
        }

        if (input.StoredTokenProblem != LicenseProblem.None)
        {
            var reason = Describe(input.StoredTokenProblem, null);
            return trial.State == LicenseState.Trial
                ? Build(input, LicenseState.Trial, trial.Edition, trial.Edition, null, trial.Days, false, input.StoredTokenProblem, $"{reason} L'essai reste actif.")
                : Build(input, LicenseState.Invalid, LicenseEdition.Free, LicenseEdition.Free, null, null, trial.Available, input.StoredTokenProblem, reason + " Édition FREE appliquée.");
        }

        return trial.State switch
        {
            LicenseState.Trial => Build(input, LicenseState.Trial, trial.Edition, trial.Edition, null, trial.Days, false, LicenseProblem.None,
                $"Essai {EditionCatalog.NameOf(trial.Edition)} : {trial.Days} jour(s) restant(s)."),
            LicenseState.TrialExpired => Build(input, LicenseState.TrialExpired, trial.Edition, LicenseEdition.Free, null, null, false, LicenseProblem.None,
                "Essai terminé : édition FREE (analyse à la demande, quarantaine, mises à jour)."),
            _ => Build(input, LicenseState.Unlicensed, LicenseEdition.Free, LicenseEdition.Free, null, null, true, LicenseProblem.None,
                "Aucune licence : édition FREE (analyse à la demande, quarantaine, mises à jour)."),
        };
    }

    public static string Describe(LicenseProblem problem, LicenseClaims? claims) => problem switch
    {
        LicenseProblem.Malformed => "Clé de licence illisible.",
        LicenseProblem.UnsupportedFormat => "Format de clé de licence non pris en charge.",
        LicenseProblem.UnknownKey => "Clé émise par un éditeur inconnu.",
        LicenseProblem.InvalidSignature => "Signature de la licence invalide (clé modifiée ou contrefaite).",
        LicenseProblem.InvalidClaims => "Contenu de la licence incohérent.",
        LicenseProblem.NotYetValid => $"Licence valable seulement à partir du {claims?.NotBefore:yyyy-MM-dd}.",
        LicenseProblem.Expired => $"Licence expirée le {claims?.ExpiresAt:yyyy-MM-dd} (période de grâce terminée).",
        LicenseProblem.WrongMachine => "Licence attribuée à un autre poste.",
        LicenseProblem.EditionNotAllowedOnServer => $"L'édition {(claims is null ? "?" : EditionCatalog.NameOf(claims.Edition))} ne couvre pas Windows Server (éditions SERVER ou ENTERPRISE requises).",
        _ => string.Empty,
    };

    private static (LicenseState State, LicenseEdition Edition, int? Days, bool Available) EvaluateTrial(LicenseInputs input)
    {
        var edition = input.IsServerOs ? LicenseEdition.Server : EditionCatalog.TrialEdition;
        if (input.TrialStartedAt is null || input.TrialEndsAt is not { } ends)
        {
            return (LicenseState.Unlicensed, edition, null, true);
        }

        return input.Now < ends
            ? (LicenseState.Trial, edition, DaysUntil(input.Now, ends), false)
            : (LicenseState.TrialExpired, edition, null, false);
    }

    private static int DaysUntil(DateTime now, DateTime end) => Math.Max(0, (int)Math.Ceiling((end - now).TotalDays));

    private static LicenseStatusDto Build(
        LicenseInputs input,
        LicenseState state,
        LicenseEdition edition,
        LicenseEdition effective,
        LicenseClaims? claims,
        int? days,
        bool trialAvailable,
        LicenseProblem problem,
        string message) =>
        new(
            state,
            edition,
            effective,
            EditionCatalog.Get(effective).Features.Order().ToList(),
            claims?.LicenseId,
            claims?.Customer,
            claims?.Seats ?? 0,
            claims?.IssuedAt,
            claims?.ExpiresAt,
            claims?.ExpiresAt.AddDays(EditionCatalog.GraceDays),
            days,
            trialAvailable && claims is null,
            input.TrialEndsAt,
            input.MachineId,
            claims?.MachineId is not null,
            input.IsServerOs,
            problem,
            message,
            input.Now);
}
