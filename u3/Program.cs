// Úloha č. 3 – Prelomenie prúdovej šifry (RC4)
//
// Súbory boli zašifrované programom stream.c: heslo je 8-ciferné číslo zadané
// ako reťazec ("10000000" až "99999999"). Z hesla sa zostaví 256-bajtový kľúč
// (heslo sa dookola opakuje) a ním sa inicializuje generátor RC4. Otvorený text
// sa potom Xor-uje s prúdom bajtov z RC4.
//
// Útok hrubou silou: vyskúšame všetkých 90 miliónov možných hesiel. Kľúčový prúd
// RC4 závisí len od hesla, nie od súboru – preto pre každé heslo vygenerujeme
// prúd raz a odskúšame ho naraz proti všetkým (ešte nevylúšteným) súborom.
// Správne heslo spoznáme podľa toho, že výsledok je platný čitateľný UTF-8 text.

using System.Collections.Concurrent;
using System.Text;

Console.OutputEncoding = Encoding.UTF8;

const int FirstKey = 10_000_000;
const int LastKey = 99_999_999;

string dataFolder = Path.Combine(AppContext.BaseDirectory, "texty");
string[] files = Directory.GetFiles(dataFolder, "*_enc.bin").Order().ToArray();
byte[][] ciphertexts = files.Select(File.ReadAllBytes).ToArray();

Console.WriteLine($"Skúšam heslá {FirstKey}..{LastKey} proti {files.Length} súborom...\n");

// Nájdené heslá: index súboru -> heslo. ConcurrentDictionary kvôli paralelizmu.
var found = new ConcurrentDictionary<int, string>();
var stopwatch = System.Diagnostics.Stopwatch.StartNew();

// Prehľadávanie rozdelíme medzi všetky jadrá procesora.
Parallel.For(FirstKey, LastKey + 1, (keyNumber, loopState) =>
{
    if (found.Count == files.Length)
    {
        loopState.Stop(); // všetky súbory už máme
        return;
    }

    string password = keyNumber.ToString();
    var rc4 = new Rc4(password);

    // Overíme len krátky začiatok každého súboru – to stačí na vylúčenie
    // drvivej väčšiny nesprávnych hesiel a je to lacné.
    const int probeLength = 48;
    byte[] keystream = rc4.NextBytes(probeLength);

    for (int fileIndex = 0; fileIndex < ciphertexts.Length; fileIndex++)
    {
        if (found.ContainsKey(fileIndex))
        {
            continue;
        }

        byte[] cipher = ciphertexts[fileIndex];
        int probe = Math.Min(probeLength, cipher.Length);
        byte[] start = new byte[probe];
        for (int i = 0; i < probe; i++)
        {
            start[i] = (byte)(cipher[i] ^ keystream[i]);
        }

        if (TextCheck.LooksLikeText(start))
        {
            found[fileIndex] = password;
        }
    }
});

stopwatch.Stop();
Console.WriteLine($"Hotovo za {stopwatch.Elapsed.TotalSeconds:F1} s.\n");

// Vypíšeme výsledky a uložíme dešifrované texty.
for (int fileIndex = 0; fileIndex < files.Length; fileIndex++)
{
    string name = Path.GetFileName(files[fileIndex]);
    if (!found.TryGetValue(fileIndex, out string? password))
    {
        Console.WriteLine($"=== {name} ===\nHeslo sa nenašlo.\n");
        continue;
    }

    byte[] plain = Xor(ciphertexts[fileIndex], new Rc4(password).NextBytes(ciphertexts[fileIndex].Length));
    string text = Encoding.UTF8.GetString(plain);
    string outputPath = Path.ChangeExtension(files[fileIndex], ".dec.txt");
    File.WriteAllBytes(outputPath, plain);

    Console.WriteLine($"=== {name} ===");
    Console.WriteLine($"Heslo: {password}");
    Console.WriteLine($"Dešifrované uložené do: {Path.GetFileName(outputPath)}");
    Console.WriteLine(text.Length > 200 ? text[..200] + " ..." : text);
    Console.WriteLine();
}


static byte[] Xor(byte[] data, byte[] keystream)
{
    byte[] result = new byte[data.Length];
    for (int i = 0; i < data.Length; i++)
    {
        result[i] = (byte)(data[i] ^ keystream[i]);
    }
    return result;
}


/// <summary>RC4 generátor kľúčového prúdu – presne ako v stream.c.</summary>
class Rc4
{
    readonly byte[] s = new byte[256];
    int i, j;

    public Rc4(string password)
    {
        // Kľúč = heslo zopakované do 256 bajtov (getKey v stream.c).
        byte[] key = new byte[256];
        for (int index = 0; index < 256; index++)
        {
            key[index] = (byte)password[index % password.Length];
        }

        // Inicializácia stavu (KSA).
        for (int index = 0; index < 256; index++)
        {
            s[index] = (byte)index;
        }
        for (int index = 0, swap = 0; index < 256; index++)
        {
            swap = (swap + s[index] + key[index]) & 0xFF;
            (s[index], s[swap]) = (s[swap], s[index]);
        }
    }

    /// <summary>Vygeneruje ďalších 'count' bajtov kľúčového prúdu (PRGA).</summary>
    public byte[] NextBytes(int count)
    {
        byte[] output = new byte[count];
        for (int n = 0; n < count; n++)
        {
            i = (i + 1) & 0xFF;
            j = (j + s[i]) & 0xFF;
            (s[i], s[j]) = (s[j], s[i]);
            output[n] = s[(s[i] + s[j]) & 0xFF];
        }
        return output;
    }
}


static class TextCheck
{
    /// <summary>
    /// Zistí, či bajty vyzerajú ako čitateľný UTF-8 text. Odreže prípadný
    /// nedokončený viacbajtový znak na konci (keďže kontrolujeme len začiatok).
    /// </summary>
    public static bool LooksLikeText(byte[] bytes)
    {
        int length = TrimIncompleteTrailingChar(bytes);
        if (length == 0)
        {
            return false;
        }

        try
        {
            string text = new UTF8Encoding(false, throwOnInvalidBytes: true)
                .GetString(bytes, 0, length);

            // Takmer všetky znaky by mali byť písmená, číslice, medzery alebo bežná interpunkcia.
            int readable = text.Count(ch =>
                char.IsLetterOrDigit(ch) || char.IsWhiteSpace(ch) || char.IsPunctuation(ch));
            return readable >= text.Length * 0.95;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    /// <summary>Vráti dĺžku bez posledného, možno odseknutého UTF-8 znaku.</summary>
    static int TrimIncompleteTrailingChar(byte[] bytes)
    {
        int length = bytes.Length;
        // Preskočíme pokračovacie bajty 10xxxxxx na konci...
        while (length > 0 && (bytes[length - 1] & 0b1100_0000) == 0b1000_0000)
        {
            length--;
        }
        // ...a ak posledný zostávajúci bajt začína viacbajtový znak, odrežeme aj ten.
        if (length > 0 && (bytes[length - 1] & 0b1000_0000) != 0)
        {
            length--;
        }
        return length;
    }
}
