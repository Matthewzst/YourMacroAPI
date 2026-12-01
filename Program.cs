using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
        policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod());
});

var app = builder.Build();
app.UseCors();
app.Urls.Add("http://0.0.0.0:5000");

var dataDir = Path.Combine(app.Environment.ContentRootPath, "Data");
var usersFilePath = Path.Combine(dataDir, "users.json");
var hashFilePath = Path.Combine(dataDir, "users.json.sha256");
var jsonOptions = new JsonSerializerOptions { WriteIndented = true };
var passwordHasher = new PasswordHasher<UserAccount>();

Directory.CreateDirectory(dataDir);
await EnsureStorageValidAsync();

app.MapPost("/api/auth/register", async (RegisterRequest request) =>
{
    if(string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrWhiteSpace(request.Password) || string.IsNullOrWhiteSpace(request.Name))
    {
        return Results.BadRequest(new { message = "Email, hasło i imię są wymagane." });
    }

    if (request.Password.Length < 6)
    {
        return Results.BadRequest(new { message = "Hasło musi mieć co najmniej 6 znaków." });
    }

    var check = await CheckStorageAsync();
    if (!check.IsValid)
    {
        return Results.Problem(detail:check.Reason, statusCode: StatusCodes.Status500InternalServerError);
    }

    var normalizedEmail = request.Email.Trim().ToLowerInvariant();
    var users = await ReadUsersAsync();

    if(users.Any(u => u.Email == normalizedEmail))
    {
        return Results.Conflict(new { message = "Użytkownik o podanym adresie e-mail już istnieje." });
    }

    var account = new UserAccount
    {
        Id = Guid.NewGuid(),
        Name = request.Name.Trim(),
        Email = normalizedEmail
    };
    account.PasswordHash = passwordHasher.HashPassword(account, request.Password);

    users.Add(account);
    await SaveUsersAndHashAsync(users);

    return Results.Ok(new
    {
        id = account.Id,
        name = account.Name,
        email = account.Email,
        message = "Rejestracja zakończona sukcesem."
    });
});

app.MapPost("/api/auth/login", async (LoginRequest request) =>
{
    if(string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrWhiteSpace(request.Password))
    {
        return Results.BadRequest(new { message = "Email i hasło są wymagane." });
    }

    var check = await CheckStorageAsync();
    if (!check.IsValid)
    {
        return Results.Problem(detail:check.Reason, statusCode: StatusCodes.Status500InternalServerError);
    }

    var normalizedEmail = request.Email.Trim().ToLowerInvariant();
    var users = await ReadUsersAsync();

    var account = users.FirstOrDefault(u => u.Email == normalizedEmail);
    if(account == null)
    {
        return Results.Unauthorized();
    }

    var verificationResult = passwordHasher.VerifyHashedPassword(account, account.PasswordHash, request.Password);
    if(verificationResult == PasswordVerificationResult.Failed)
    {
        return Results.Unauthorized();
    }

    return Results.Ok(new
    {
        id = account.Id,
        email = account.Email,
        message = "Logowanie zakończone sukcesem."
    });
});


app.MapGet("/api/storage/check", async () =>
{
    var check = await CheckStorageAsync();
    return Results.Ok(new
    {
        usersFileExists = File.Exists(usersFilePath),
        hashFileExists = File.Exists(hashFilePath),
        isValid = check.IsValid,
        reason = check.Reason
    });
});

app.Run();

async Task EnsureStorageValidAsync()
{
    if (!File.Exists(usersFilePath))
    {
        await SaveUsersAndHashAsync([]);
        return;
    }

    if (!File.Exists(hashFilePath))
    {
        var bytes = await File.ReadAllBytesAsync(usersFilePath);
        await File.WriteAllTextAsync(hashFilePath, ComputeSha256(bytes));
    }
}

async Task<(bool IsValid, string Reason)> CheckStorageAsync()
{
    if (!File.Exists(usersFilePath))
    {
        return (false, "Plik users.json nie istnieje.");
    }
    if (!File.Exists(hashFilePath))
    {
        return (false, "Plik users.json.sha256 nie istnieje.");
    }
    var bytes = await File.ReadAllBytesAsync(usersFilePath);
    var actualHash = ComputeSha256(bytes);
    var expectedHash = (await File.ReadAllTextAsync(hashFilePath)).Trim();
    if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
    {
        return (false, "Suma kontrolna SHA-256 nie pasuje do zawartości pliku users.json.");
    }
    return (true, "Pliki są poprawne i suma kontrolna jest poprawna.");
}

async Task<List<UserAccount>> ReadUsersAsync()
{
    var json = await File.ReadAllTextAsync(usersFilePath);
    return JsonSerializer.Deserialize<List<UserAccount>>(json) ?? [];
}

async Task SaveUsersAndHashAsync(List<UserAccount> users)
{
    var json = JsonSerializer.Serialize(users, jsonOptions);
    var bytes = Encoding.UTF8.GetBytes(json);
    await File.WriteAllBytesAsync(usersFilePath, bytes);
    await File.WriteAllTextAsync(hashFilePath, ComputeSha256(bytes));
}

static string ComputeSha256(byte[] type)
{
    var hashBytes = SHA256.HashData(type);
    return Convert.ToHexString(hashBytes);
}

record RegisterRequest(string Email, string Password, string Name);
record LoginRequest(string Email, string Password);

class UserAccount
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
}