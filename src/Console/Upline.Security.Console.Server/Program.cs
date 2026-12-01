using Microsoft.EntityFrameworkCore;
using Serilog;
using Upline.Security.Console.Server;
using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Endpoints;
using Upline.Security.Console.Server.Security;
using Upline.Security.Console.Server.Services;

// Console d'administration UPLINE SECURITY : serveur HTTPS (service Windows ou console) qui
// reçoit les rapports des postes et sert l'interface web d'administration.
//   Upline.Security.Console.exe                         démarre la console
//   Upline.Security.Console.exe reset-password <compte>  réinitialise un mot de passe
var app = ConsoleHost.Build(args);
if (args is ["reset-password", var userName])
{
    await using (app)
    {
        var password = await app.Services.GetRequiredService<ConsoleBootstrapper>().ResetPasswordAsync(userName, CancellationToken.None);
        await Console.Out.WriteLineAsync(password is null ? $"Compte « {userName} » introuvable." : $"Nouveau mot de passe temporaire pour « {userName} » : {password}");
        return password is null ? 1 : 0;
    }
}

try
{
    await app.RunAsync();
    return 0;
}
#pragma warning disable CA1031 // Point d'entrée : toute erreur fatale est journalisée.
catch (Exception ex)
#pragma warning restore CA1031
{
    Log.Fatal(ex, "Arrêt fatal de la console UPLINE SECURITY");
    return 1;
}
finally
{
    await Log.CloseAndFlushAsync();
}
