using System.Net;
using System.Text.Json;
using Cgcp.Cryptography;

namespace Cgcp;


public sealed class Server : IDisposable
{
    private readonly HttpListener listener = new();
    private readonly string dataDirectory;
    private readonly Dictionary<string, User> users = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> sessions = new(); // Токен -> ID пользователя.
    public Server(string address, string dataDirectory)
    {
        var uri = new Uri(address);
        if (uri.Scheme != "http" || !uri.IsLoopback || uri.AbsolutePath != "/" || uri.Query != "" || uri.UserInfo != "")
            throw new ArgumentException("Используйте локальный адрес вида http://127.0.0.1:5080/.");
        this.dataDirectory = Path.GetFullPath(dataDirectory);
        Directory.CreateDirectory(this.dataDirectory);
        string path = Path.Combine(this.dataDirectory, "users.json");
        if (File.Exists(path))
        {
            User[] saved = JsonSerializer.Deserialize<User[]>(File.ReadAllText(path))
                ?? throw new InvalidDataException("Повреждён список пользователей.");
            foreach (User user in saved)
            {
                if (user.HashAlgorithm != "SHA256")
                    throw new InvalidDataException("База пользователей создана другой версией. Укажите новый каталог: -Data data-sha256.");
                if (user.Id is not { Length: 32 } || !user.Id.All(Uri.IsHexDigit) ||
                    string.IsNullOrWhiteSpace(user.Login) || user.Salt is not { Length: 32 } ||
                    !user.Salt.All(Uri.IsHexDigit) || user.PasswordHash is not { Length: 64 } ||
                    !user.PasswordHash.All(Uri.IsHexDigit) || !users.TryAdd(user.Login, user))
                    throw new InvalidDataException("Повреждена запись пользователя.");
            }
        }
        listener.Prefixes.Add(uri.AbsoluteUri);
    }

    public async Task RunAsync(CancellationToken cancellation)
    {
        listener.Start();
        try
        {
            while (!cancellation.IsCancellationRequested)
            {
                HttpListenerContext context = await listener.GetContextAsync().WaitAsync(cancellation);
                await HandleAsync(context, cancellation);
            }
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        finally { listener.Stop(); }
    }

    private async Task HandleAsync(HttpListenerContext context, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        Response response;
        try
        {
            if (context.Request.HttpMethod != "POST" || context.Request.Url?.AbsolutePath != "/api")
                throw new ArgumentException("Используйте POST /api.");
            long length = context.Request.ContentLength64;
            if (length <= 0 || length > 24 * 1024 * 1024)
                throw new ArgumentException("Нужен Content-Length от 1 байта до 24 МиБ.");
            var bytes = new byte[(int)length];
            await context.Request.InputStream.ReadExactlyAsync(bytes, timeout.Token);
            Request request = JsonSerializer.Deserialize<Request>(bytes)
                ?? throw new ArgumentException("Пустой запрос.");
            response = await ExecuteAsync(request, timeout.Token);
            response.Success = true;
        }
        catch (Exception error)
        {
            response = new Response { Message = error is OperationCanceledException
                ? "Время ожидания истекло или сервер остановлен." : error.Message };
        }
        try
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(response);
            context.Response.ContentType = "application/json; charset=utf-8";
            context.Response.ContentLength64 = bytes.Length;
            await context.Response.OutputStream.WriteAsync(bytes, timeout.Token);
        }
        catch (Exception error) { Console.Error.WriteLine($"Ответ не доставлен: {error.Message}"); }
        finally
        {
            try { context.Response.Close(); }
            catch (Exception error) { Console.Error.WriteLine("Соединение уже закрыто: " + error.Message); }
        }
    }

    private async Task<Response> ExecuteAsync(Request request, CancellationToken cancellation)
    {
        if (request.Operation is "register" or "login")
        {
            if (string.IsNullOrWhiteSpace(request.Login) || request.Login.Length is < 3 or > 40 ||
                !request.Login.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.'))
                throw new ArgumentException("Логин: 3–40 латинских букв, цифр, символов _, - или .");
            if (request.Password is null || request.Password.Length is < 8 or > 256)
                throw new ArgumentException("Пароль: от 8 до 256 символов.");
            if (request.Operation == "register")
            {
                if (users.ContainsKey(request.Login))
                    throw new ArgumentException("Такой логин уже зарегистрирован.");
                byte[] salt = Security.RandomBytes(16);
                var user = new User(Security.NewId(), request.Login, Convert.ToHexString(salt),
                    Convert.ToHexString(Security.PasswordHash(request.Password, salt)), "SHA256");
                string path = Path.Combine(dataDirectory, "users.json");
                await File.WriteAllTextAsync(path + ".tmp", JsonSerializer.Serialize(users.Values.Append(user)), cancellation);
                File.Move(path + ".tmp", path, overwrite: true);
                users.Add(user.Login, user);
                return new Response { Message = "Пользователь зарегистрирован." };
            }
            if (!users.TryGetValue(request.Login, out User? found) || !Security.Equal(
                Security.PasswordHash(request.Password, Convert.FromHexString(found.Salt)), Convert.FromHexString(found.PasswordHash)))
                throw new ArgumentException("Неверный логин или пароль.");
            string token = Convert.ToHexString(Security.RandomBytes(32));
            sessions.Add(token, found.Id);
            return new Response { Token = token, Message = "Вход выполнен." };
        }

        if (request.Token is null || !sessions.TryGetValue(request.Token, out string? userId))
            throw new ArgumentException("Сначала войдите в учётную запись.");
        string directory = Path.Combine(dataDirectory, "files", userId);
        Directory.CreateDirectory(directory);
        switch (request.Operation)
        {
            case "logout":
                sessions.Remove(request.Token);
                return new Response { Message = "Сеанс завершён." };
            case "list":
                return new Response { Files = Directory.GetFiles(directory, "*.enc")
                    .OrderBy(Path.GetFileName).Select(path => new FileEntry(Path.GetFileNameWithoutExtension(path),
                        $"/files/{userId}/{Path.GetFileName(path)}", new FileInfo(path).Length)).ToArray() };
            case "upload":
            case "download":
            case "delete":
                ValidateName(request.Name);
                string file = Path.Combine(directory, request.Name + ".enc");
                if (request.Operation == "upload")
                {
                    if (File.Exists(file))
                        throw new IOException("Файл с таким именем уже есть. Переименуйте исходный файл.");
                    if (request.Data is null || request.Data.Length < 21 || request.Data.Length > FileCipher.MaxFileSize + 37)
                        throw new ArgumentException("Недопустимый размер зашифрованного файла.");
                    try
                    {
                        await File.WriteAllBytesAsync(file + ".tmp", request.Data, cancellation);
                        File.Move(file + ".tmp", file);
                    }
                    finally { if (File.Exists(file + ".tmp")) File.Delete(file + ".tmp"); }
                    return new Response { Message = "Файл загружен." };
                }
                if (!File.Exists(file))
                    throw new FileNotFoundException("Файл не найден.");
                if (request.Operation == "download")
                    return new Response { Data = await File.ReadAllBytesAsync(file, cancellation) };
                File.Delete(file);
                return new Response { Message = "Файл удалён." };
            default:
                throw new ArgumentException("Неизвестная операция.");
        }
    }

    private static void ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 120 || name is "." or ".." ||
            name.EndsWith('.') || name.EndsWith(' ') || name.Any(c => char.IsControl(c) || "\\/:*?\"<>|".Contains(c)))
            throw new ArgumentException("Недопустимое имя файла!! Укажите имя без пути.");
        string stem = name.Split('.')[0].ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" ||
            (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && char.IsDigit(stem[3])))
            throw new ArgumentException("Это имя зарезервировано ОС.");
    }

    public void Dispose() => listener.Close();
}
