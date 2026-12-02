using System;
using System.Windows;

using System.Windows.Threading;

using FORENXAI.Desktop.Services;

namespace FORENXAI.Desktop;

public partial class App : Application
{
    private BackendProcessService? backendProcessService;


    // =========================================================
    // APPLICATION STARTUP
    // =========================================================

    protected override async void OnStartup(
        StartupEventArgs e)
    {
        base.OnStartup(e);

        backendProcessService =
            new BackendProcessService();

        var startupWindow = new StartupWindow();
        startupWindow.Show();
        await Dispatcher.InvokeAsync(
            static () => { },
            DispatcherPriority.ApplicationIdle);

        try
        {
            await backendProcessService
                .EnsureBackendRunningAsync();

            var mainWindow = new MainWindow();
            MainWindow = mainWindow;
            mainWindow.Show();
            ShutdownMode = ShutdownMode.OnMainWindowClose;
            await Dispatcher.InvokeAsync(
                static () => { },
                DispatcherPriority.ApplicationIdle);
            startupWindow.Close();
        }
        catch (Exception ex)
        {
            startupWindow.Close();

            MessageBox.Show(
                "FORENXAI could not start its backend service.\n\n" +
                ex.Message,
                "FORENXAI Startup Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error
            );

            Shutdown();
            return;
        }
    }


    // =========================================================
    // APPLICATION SHUTDOWN
    // =========================================================

    protected override void OnExit(
        ExitEventArgs e)
    {
        try
        {
            backendProcessService?
                .StopBackendIfOwned();
        }
        catch
        {
            // Application shutdown must continue even if
            // the backend process has already exited.
        }

        backendProcessService?
            .Dispose();

        base.OnExit(e);
    }
}
