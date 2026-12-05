class Stream
{
    readonly byte[] s = new byte[256];
    int i, j;

    public Stream(string password)
    {
        byte[] key = new byte[256];
        for (int index = 0; index < 256; index++)
        {
            key[index] = (byte)password[index % password.Length];
        }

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
