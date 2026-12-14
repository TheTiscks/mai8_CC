namespace Cgcp;


public sealed class Request
{
    public string Operation { get; set; } = "";
    public string Login { get; set; } = "";
    public string Password { get; set; } = "";
    public string Token { get; set; } = "";
    public string Name { get; set; } = "";
    public byte[] Data { get; set; } = [];
}

public sealed class Response
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public string Token { get; set; } = "";
    public FileEntry[] Files { get; set; } = [];
    public byte[] Data { get; set; } = [];
}

public sealed record FileEntry(string Name, string Path, long Size);
public sealed record User(string Id, string Login, string Salt, string PasswordHash, string HashAlgorithm = "");
