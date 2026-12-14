using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Cgcp.Cryptography;

namespace Cgcp;

public sealed class Client : IDisposable
{
    private readonly HttpClient http;
    private string token = "";

    public Client(string address)
    {
        var uri = new Uri(address);
        if (uri.Scheme != "http" || !uri.IsLoopback || uri.AbsolutePath != "/" || uri.Query != "" || uri.UserInfo != "")
            throw new ArgumentException("Используйте локальный адрес вида http://127.0.0.1:5080/.");
        http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            BaseAddress = uri, Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = 24 * 1024 * 1024
        };
    }

    public async Task<Response> SendAsync(Request request, CancellationToken cancellation = default)
    {
        request.Token = token;
        using var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(request));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using HttpResponseMessage answer = await http.PostAsync("api", content, cancellation);
        answer.EnsureSuccessStatusCode();
        Response response = JsonSerializer.Deserialize<Response>(await answer.Content.ReadAsByteArrayAsync(cancellation))
            ?? throw new InvalidDataException("Пустой ответ сервера.");
        if (!response.Success)
            throw new InvalidOperationException(response.Message);
        if (request.Operation == "login") token = response.Token;
        if (request.Operation == "logout") token = "";
        return response;
    }

    public async Task RunAsync(CancellationToken cancellation)
    {
        Console.WriteLine("Хранилище файлов — LOKI97 / RC5-32/12/16");
        bool running = true;
        while (running && !cancellation.IsCancellationRequested)
        {
            Console.WriteLine("\n1 Регистрация | 2 Вход | 3 Список | 4 Загрузить | 5 Скачать | 6 Удалить | 7 Ключ | 8 Выход из учётной записи | 0 Завершить");
            try
            {
                string choice = Read("Действие: ", cancellation);
                switch (choice)
                {
                    case "0": running = false; break;
                    case "1":
                    case "2":
                        string login = Read("Логин: ", cancellation);
                        string password = Read("Пароль: ", cancellation, secret: true);
                        if (choice == "1" && password != Read("Повтор пароля: ", cancellation, secret: true))
                            throw new ArgumentException("Пароли не совпадают.");
                        if (choice == "2" && token != "")
                            await SendAsync(new Request { Operation = "logout" }, cancellation);
                        Response result = await SendAsync(new Request { Operation = choice == "1" ? "register" : "login",
                            Login = login, Password = password }, cancellation);
                        Console.WriteLine(result.Message);
                        break;
                    case "3": await ListAsync(cancellation); break;
                    case "4": await UploadAsync(cancellation); break;
                    case "5": await DownloadAsync(cancellation); break;
                    case "6":
                        FileEntry? selected = await SelectFileAsync(cancellation);
                        if (selected is not null && Read("Удалить файл? Введите да: ", cancellation) == "да")
                            Console.WriteLine((await SendAsync(new Request { Operation = "delete", Name = selected.Name }, cancellation)).Message);
                        break;
                    case "7":
                        Console.WriteLine("Ключ: " + Convert.ToHexString(Security.RandomBytes(16)));
                        Console.WriteLine("Сохраните его отдельно: он подходит обоим алгоритмам.");
                        break;
                    case "8": Console.WriteLine((await SendAsync(new Request { Operation = "logout" }, cancellation)).Message); break;
                    default: Console.WriteLine("Введите номер от 0 до 8."); break;
                }
            }
            catch (EndOfStreamException) { running = false; }
            catch (OperationCanceledException) { Console.WriteLine("Операция отменена или время ожидания истекло."); }
            catch (Exception error) { Console.WriteLine("Ошибка: " + error.Message); }
        }
        if (token != "" && !cancellation.IsCancellationRequested)
        {
            try { await SendAsync(new Request { Operation = "logout" }, cancellation); }
            catch (Exception error) { Console.WriteLine("Сеанс на сервере не закрыт: " + error.Message); }
        }
    }

    private async Task UploadAsync(CancellationToken cancellation)
    {
        if (token == "") throw new InvalidOperationException("Сначала войдите в учётную запись.");
        string path = Read("Путь к файлу: ", cancellation).Trim('"');
        await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length > FileCipher.MaxFileSize) throw new IOException("Максимум — 16 МиБ.");
        CipherKind kind = Read("1 — LOKI97, 2 — RC5: ", cancellation) switch
        {
            "1" => CipherKind.Loki97, "2" => CipherKind.Rc5,
            _ => throw new ArgumentException("Введите 1 или 2.")
        };
        byte[] key = Convert.FromHexString(Read("Ключ HEX: ", cancellation, secret: true));
        var plain = new byte[(int)input.Length];
        try
        {
            await input.ReadExactlyAsync(plain, cancellation);
            byte[] encrypted = FileCipher.Encrypt(plain, key, kind);
            Response result = await SendAsync(new Request { Operation = "upload", Name = Path.GetFileName(path), Data = encrypted }, cancellation);
            Console.WriteLine(result.Message);
        }
        finally { Array.Clear(key); Array.Clear(plain); }
    }

    private async Task DownloadAsync(CancellationToken cancellation)
    {
        FileEntry? file = await SelectFileAsync(cancellation);
        if (file is null) return;
        string path = Path.GetFullPath(Read("Сохранить в новый файл: ", cancellation).Trim('"'));
        if (File.Exists(path)) throw new IOException("Этот файл уже существует.");
        byte[] key = Convert.FromHexString(Read("Ключ HEX: ", cancellation, secret: true));
        string temporary = path + "." + Security.NewId() + ".tmp";
        byte[] plain = [];
        try
        {
            Response result = await SendAsync(new Request { Operation = "download", Name = file.Name }, cancellation);
            plain = FileCipher.Decrypt(result.Data, key);
            await File.WriteAllBytesAsync(temporary, plain, cancellation);
            File.Move(temporary, path);
            Console.WriteLine("Сохранено: " + path);
        }
        finally
        {
            Array.Clear(key);
            Array.Clear(plain);
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private async Task<FileEntry[]> ListAsync(CancellationToken cancellation)
    {
        FileEntry[] files = (await SendAsync(new Request { Operation = "list" }, cancellation)).Files;
        if (files.Length == 0) Console.WriteLine("Файлов пока нет.");
        for (int i = 0; i < files.Length; i++)
            Console.WriteLine($"{i + 1}. {files[i].Name} — {files[i].Size} байт\n   {files[i].Path}");
        return files;
    }

    private async Task<FileEntry?> SelectFileAsync(CancellationToken cancellation)
    {
        FileEntry[] files = await ListAsync(cancellation);
        if (files.Length == 0) return null;
        if (!int.TryParse(Read("Номер файла (0 — отмена): ", cancellation), out int number) || number < 0 || number > files.Length)
            throw new ArgumentException("Неверный номер файла.");
        return number == 0 ? null : files[number - 1];
    }

    private static string Read(string prompt, CancellationToken cancellation, bool secret = false)
    {
        Console.Write(prompt);
        if (Console.IsInputRedirected) return Console.ReadLine() ?? throw new EndOfStreamException();
        var text = new StringBuilder();
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!Console.KeyAvailable)
            {
                cancellation.WaitHandle.WaitOne(25);
                continue;
            }
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return text.ToString();
            }
            if (key.Key == ConsoleKey.Backspace && text.Length > 0)
            {
                text.Length--;
                Console.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar) && text.Length < 4096)
            {
                text.Append(key.KeyChar);
                Console.Write(secret ? '*' : key.KeyChar);
            }
        }
    }

    public void Dispose() => http.Dispose();
}
