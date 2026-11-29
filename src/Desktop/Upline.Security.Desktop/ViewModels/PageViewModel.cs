using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

/// <summary>Base des pages : chargement asynchrone, état d'erreur réel, rafraîchissement.</summary>
public abstract partial class PageViewModel : ObservableObject
{
    protected PageViewModel(AgentConnection connection)
    {
        Connection = connection;
    }

    protected AgentConnection Connection { get; }

    protected static LocalizationManager L => LocalizationManager.Instance;

    [ObservableProperty]
    public partial bool IsLoading { get; set; }

    [ObservableProperty]
    public partial string? ErrorMessage { get; set; }

    [ObservableProperty]
    public partial bool HasLoaded { get; set; }

    /// <summary>Vrai si la page lit des données du service.</summary>
    public virtual bool RequiresAgent => true;

    [RelayCommand]
    public async Task RefreshAsync()
    {
        if (RequiresAgent && Connection.State != ConnectionState.Connected)
        {
            ErrorMessage = L["Error_NotConnected"];
            return;
        }

        IsLoading = true;
        ErrorMessage = null;
        try
        {
            await LoadAsync(CancellationToken.None);
            HasLoaded = true;
        }
        catch (AgentRequestException ex)
        {
            ErrorMessage = ex.ErrorCode == ErrorCodes.AccessDenied ? L["Error_AccessDenied"] : ex.Message;
        }
        catch (Exception ex) when (ex is System.IO.IOException or TimeoutException or OperationCanceledException)
        {
            ErrorMessage = L["Error_NotConnected"];
        }
        finally
        {
            IsLoading = false;
        }
    }

    public virtual void OnNotification(LocalNotification notification)
    {
    }

    protected abstract Task LoadAsync(CancellationToken cancellationToken);
}
