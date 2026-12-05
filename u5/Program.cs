using System.Diagnostics;
using System.Text;

Console.OutputEncoding = Encoding.UTF8;

string baseDir = AppContext.BaseDirectory;
string dataDir = Path.Combine(baseDir, "texty");

var users = new List<User>();
foreach (string file in Directory.GetFiles(dataDir, "shadow*.txt").Order())
{
    string fileName = Path.GetFileName(file);
    foreach (string line in File.ReadAllLines(file))
    {
        string[] parts = line.Split(':');
        if (parts.Length == 3)
        {
            users.Add(new User(fileName, parts[0], parts[1], Convert.FromBase64String(parts[2]))); // uklada odtlacok ako bajty aby som nestracal cas pri cryptovani
        }
    }
}

var cracker = new Cracker(users, TimeSpan.FromMinutes(100));
string[] fileNames = users.Select(u => u.File).Distinct().Order().ToArray();

// Console.WriteLine("Kategoria [1] ...");
// cracker.TryNames(LoadNames(@"slovnik_mien\mena.txt"));

string lower = "klmnopqrstuvwxyzabcdefghij";
string alphaNumeric = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

// Console.WriteLine("Kategorie [2][3]...");
// cracker.BruteForce(alphaNumeric, length: 4, Category.AlphaNum);
// cracker.BruteForce(alphaNumeric, length: 5, Category.AlphaNum);
// cracker.BruteForce(lower, length: 6, Category.Lower);
// cracker.BruteForce(lower, length: 7, Category.Lower);

cracker.PrintResults(fileNames);


static string[] LoadNames(string path)
{
    return File.ReadAllLines(path)
        .Select(line => line.Trim())
        .Where(line => line.Length > 0 && !line.StartsWith('#'))
        .SelectMany(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        .Distinct()
        .ToArray();
}
