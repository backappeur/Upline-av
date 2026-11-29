namespace Upline.Security.Data.Models;

/// <summary>Base : identifiant GUID généré côté application.</summary>
public abstract class Entity
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
}
