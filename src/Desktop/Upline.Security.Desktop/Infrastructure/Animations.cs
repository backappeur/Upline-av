using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace Upline.Security.Desktop.Infrastructure;

/// <summary>
/// Animations d'apparition réutilisables : <c>infra:Animations.RiseIn="120"</c> fait apparaître
/// l'élément en fondu avec un léger glissement, après le délai indiqué (ms).
/// Respecte le réglage Windows « Afficher les animations » (SystemParameters.ClientAreaAnimation).
/// </summary>
public static class Animations
{
    public static readonly DependencyProperty RiseInProperty = DependencyProperty.RegisterAttached(
        "RiseIn", typeof(double), typeof(Animations), new PropertyMetadata(-1d, OnRiseInChanged));

    public static double GetRiseIn(DependencyObject element) => (double)element.GetValue(RiseInProperty);

    public static void SetRiseIn(DependencyObject element, double value) => element.SetValue(RiseInProperty, value);

    private static void OnRiseInChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not FrameworkElement element || (double)e.NewValue < 0)
        {
            return;
        }

        if (!SystemParameters.ClientAreaAnimation)
        {
            return;
        }

        element.Opacity = 0;
        var translate = new TranslateTransform(0, 18);
        element.RenderTransform = translate;
        element.Loaded += (_, _) =>
        {
            var delay = TimeSpan.FromMilliseconds(GetRiseIn(element));
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            element.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(380)) { BeginTime = delay, EasingFunction = ease });
            translate.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(18, 0, TimeSpan.FromMilliseconds(480)) { BeginTime = delay, EasingFunction = ease });
        };
    }
}
