using System.Text;

namespace Cgcp;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        try
        {
            Console.InputEncoding = Encoding.UTF8;
            Console.OutputEncoding = Encoding.UTF8;
            if (args.Length == 0 || args[0] is not ("server" or "client"))
            {
                Console.WriteLine("Запуск: CGCP server|client [http://127.0.0.1:5080/] [каталог данных сервера]");
                return 0;
            }
            if (args.Length > (args[0] == "server" ? 3 : 2))
                throw new ArgumentException("Слишком много параметров запуска.");
            string address = args.Length > 1 ? args[1] : "http://127.0.0.1:5080/";
            using var stop = new CancellationTokenSource();
            ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; stop.Cancel(); };
            Console.CancelKeyPress += handler;
            try
            {
                if (args[0] == "server")
                {
                    string directory = args.Length > 2 ? args[2] : "data";
                    using var server = new Server(address, directory);
                    Task running = server.RunAsync(stop.Token);
                    if (!running.IsFaulted) Console.WriteLine($"Сервер: {address}\nДанные: {Path.GetFullPath(directory)}\nОстановка: Ctrl+C.");
                    await running;
                }
                else
                {
                    using var client = new Client(address);
                    await client.RunAsync(stop.Token);
                }
            }
            finally { Console.CancelKeyPress -= handler; }
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine("Ошибка: " + error.Message);
            return 1;
        }
    }
}
