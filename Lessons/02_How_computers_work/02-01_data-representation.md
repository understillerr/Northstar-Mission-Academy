# Lesson 2.1: How computers represent data

Module 2: How computers work · about 70 minutes · status: published · facts checked 2026-10-29

## Why this matters

A Northstar analyst opens the research portal's web server log, the file where the server records each request it receives, and sees this line:

```text
GET /files?name=%2e%2e%2f%2e%2e%2fetc%2fpasswd
```

`GET` is the web's word for "send me this," and the text after `name=` is the file the visitor asked for. To someone who can't read it, that's noise. To someone who can, it says: "go up two folders and fetch the system's account list." The attacker wrote `../` in a form the portal's filter didn't recognize. A filter is a check that rejects requests containing known-bad text.

Security work is full of moments like this. Packet captures (recordings of network traffic), memory dumps (copies of what a computer was holding in memory), malware samples and forensic disk images (exact copies of a drive) all show raw data as hexadecimal numbers. Attackers hide text inside encodings to slip past filters. Investigators misread timestamps and addresses when they read bytes in the wrong order. Every one of those problems comes down to the same skill: knowing how a computer turns numbers and text into bits, and how to turn them back.

This lesson teaches that skill. It's the first technical lesson in the course, and almost every later module uses it.

## Before you start

This lesson needs only Module 1. To run the commands, you need a Linux terminal: your everyday WSL2 Ubuntu terminal from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), a Linux guest in that lab, or one of the browser options from that lesson. If you can't run them yet, read the outputs shown here; they're from a real run on WSL2 Ubuntu 24.04.

## What you'll be able to do

- Convert numbers between decimal, binary and hexadecimal, and explain why security tools display hex.
- Read a hex dump and find the text and file signatures in it.
- Explain what a character encoding is, and how ASCII, UTF-8, percent-encoding and Base64 differ.
- Explain endianness and read a multi-byte value in either byte order.
- Decode an encoded attack string from a log and explain why encodings matter to filters.

## Binary and hexadecimal

### The problem

Computers store everything as electrical states that are either on or off. Text, pictures, programs and network packets all end up as long runs of those two states. People can't read millions of ons and offs, so we need a compact way to write them down that still maps exactly to the bits. That's what binary and hexadecimal are for.

### Bits and bytes

A **bit** is a single binary digit: 0 or 1. A **byte** is a group of eight bits, and it's the basic unit computers use to store and address data. One byte can hold 2 to the power of 8, or 256, different values: 0 to 255.

### Binary: counting with two digits

The decimal system you use every day has ten digits (0 to 9), and each position is worth ten times the one to its right: ones, tens, hundreds. **Binary** is the same idea with two digits, so each position is worth twice the one to its right:

| Position value | 128 | 64 | 32 | 16 | 8 | 4 | 2 | 1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Bits of 200 | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 0 |

To read the binary number 11001000, add the position values where there's a 1: 128 + 64 + 8 = 200.

To convert a decimal number to binary, subtract the largest position value that fits, write a 1 there, and repeat with what's left. For 200: 128 fits (72 left), 64 fits (8 left), 32 and 16 don't, 8 fits (0 left), and the rest are 0. That gives 11001000.

### Hexadecimal: binary made readable

Binary is exact but long. **Hexadecimal** (hex) is base 16: it uses the digits 0 to 9 and then the letters A to F for the values 10 to 15. Its value for security work comes from one fact: one hex digit stands for exactly four bits, so one byte is always exactly two hex digits.

| Binary | Hex | Decimal |
| --- | --- | --- |
| 0000 | 0 | 0 |
| 0001 | 1 | 1 |
| 0010 | 2 | 2 |
| 0011 | 3 | 3 |
| 0100 | 4 | 4 |
| 0101 | 5 | 5 |
| 0110 | 6 | 6 |
| 0111 | 7 | 7 |
| 1000 | 8 | 8 |
| 1001 | 9 | 9 |
| 1010 | A | 10 |
| 1011 | B | 11 |
| 1100 | C | 12 |
| 1101 | D | 13 |
| 1110 | E | 14 |
| 1111 | F | 15 |

To turn 11001000 into hex, split it into two groups of four: 1100 is C and 1000 is 8. So 200 is C8 in hex. Writers mark hex with a prefix, usually `0x` (as in `0xC8`) so nobody reads it as decimal; capital and small letters mean the same thing.

The picture walks the number 200 through all three bases.

![Decimal 200 written as eight bits under the position values 128 to 1: the bits for 128, 64 and 8 are 1, which add up to 200. The bits split into two groups of four, 1100 and 1000, which are the hex digits C and 8, so 200 is 0xC8.](assets/02-01-number-bases.svg)

To read hex as decimal, use position values again. Each hex position is worth 16 times the one to its right: 1, 16, 256, 4096. So `0xC8` is 12 times 16 plus 8, which is 200, and `0x2E` is 2 times 16 plus 14, which is 46.

You can check any conversion with Python. `python3 -c` runs the one line of Python inside the quotes and then exits. **Linux**

```bash
# Run one line of Python (-c): show 200 in binary and hex, and read hex c8 back as a decimal number
python3 -c "print(bin(200), hex(200), int('c8', 16))"
```

```text
0b11001000 0xc8 200
```

`bin` shows binary with a `0b` prefix, `hex` shows hex with `0x`, and `int('c8', 16)` reads `c8` as a base-16 number and gives back 200.

### Hex dumps

A **hex dump** shows the raw bytes of data as hex, usually with a readable-text column beside it. It's how packet tools, forensic tools and malware tools show you what's really there. On Linux, `xxd` makes one. In the command below, `printf 'Hi!'` outputs the three characters Hi! with nothing added, and the `|` (called a pipe) hands that output to `xxd` as its input. Module 3 covers pipes properly.

**Linux**

```bash
# Send the three characters Hi! (no line break) into xxd, which shows each byte in hex beside the text
printf 'Hi!' | xxd
```

```text
00000000: 4869 21                                  Hi!
```

Read it in three parts:

- `00000000:` is the **offset**, the position of the first byte on that line, counted from 0 and written in hex. `xxd` puts 16 bytes on a line, so the second line of a longer dump starts at offset `00000010`, which is hex for 16.
- `4869 21` is the data, two hex digits per byte. `xxd` prints the bytes in groups of two with a space between groups, so `4869` is two separate bytes, `48` and `69`, not one number: `48` is "H", `69` is "i" and `21` is "!".
- `Hi!` on the right is the same bytes shown as text. Bytes that aren't printable text appear as dots. The table that maps `48` to "H" is called ASCII; the next section covers it.

### Worked example: identifying a file from its first bytes

Many file formats start with a fixed sequence of bytes called a **file signature** (or "magic number"), so programs can recognize the format no matter what the file is named. Investigators rely on this, because attackers rename files: a program called `report.pdf` is still a program.

Here are the first 16 bytes of the Linux `ls` program. `head -c 16` outputs only the first 16 bytes of the file `/bin/ls`, and the pipe hands them to `xxd`:

**Linux**

```bash
# Take the first 16 bytes (-c 16) of the program file /bin/ls and show them in hex with xxd
head -c 16 /bin/ls | xxd
```

```text
00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............
```

Walk through it:

1. **Find the first four bytes:** `7f 45 4c 46`.
2. **Convert the readable ones:** `45` is "E", `4c` is "L" and `46` is "F". The text column confirms it: `.ELF`. The first byte, `7f`, isn't printable, so it shows as a dot.
3. **Compare with the specification.** The Linux manual page for ELF says an ELF file's first four bytes are `0x7f` followed by "E", "L", "F". ELF is the format Linux uses for compiled programs and for the code libraries they share. You asked for `/bin/ls`, so you know this one is a program. For an unknown file, the signature tells you it holds compiled code for Linux or a similar system, whatever its name says.
4. **Keep reading.** The sixth byte, `01`, matters in the next section: it records the byte order the rest of the file uses.

The same check works for other formats, because many of them define their own signature. A PNG image, for example, always starts with the eight bytes `89 50 4e 47 0d 0a 1a 0a`, and the second, third and fourth of those spell "PNG". If a file named `invoice.pdf` starts with the ELF signature, you're not looking at a PDF, whatever the name says.

### Check your understanding

1. Convert the decimal number 37 to binary and to hex. Show your steps.
2. Explain to a classmate why a byte is always written as exactly two hex digits, never one or three.
3. A colleague opened `photo.jpg` in a hex viewer and saw it start `7f 45 4c 46`. Explain to them what the file really is and why the mismatch is a warning sign.

## Encodings and endianness

### The problem

Bytes are just numbers. A computer needs agreed rules to know whether `48 69 21` means the text "Hi!", three small numbers, or part of one large number. Those rules are encodings and byte orders. When two systems, or a system and a person, apply different rules to the same bytes, things break: text turns to garbage, filters miss attacks, and investigators read the wrong timestamp.

### Character encodings

A **character encoding** is a rule that maps characters to byte values and back.

**ASCII** is the original encoding for English text. It assigns the values 0 to 127 to letters, digits, punctuation and some control codes, one byte per character. That's why "H" was `48` above. A few anchors are worth memorizing: `41` is "A", `61` is "a", `30` is the digit "0", `20` is a space, and `0a` is the line-feed control code that ends a line on Linux. The rest follow in order, so `42` is "B" and `31` is "1".

ASCII has no room for "é", "ñ", Chinese characters or emoji. **Unicode** assigns a number, called a code point, to characters from nearly every writing system, and **UTF-8** is the most common way to store those code points as bytes. RFC 3629, the standard that defines UTF-8, says it uses one to four bytes per character, and that every ASCII character is stored as the same single byte it has in ASCII. So plain English text is identical in ASCII and UTF-8, and other characters take more bytes. That gives you a rule for reading dumps: in UTF-8, any byte from `00` to `7f` is a plain ASCII character, and every byte of a multi-byte character is `80` or higher.

**Linux**

```bash
# Show the bytes behind the word café in hex, to see how many bytes the é takes
printf 'café' | xxd
```

```text
00000000: 6361 66c3 a9                             caf..
```

"c", "a" and "f" are one byte each (`63 61 66`). "é" takes two bytes, `c3 a9`, and the text column shows them as two dots because neither byte is printable on its own. Four characters, five bytes:

**Linux**

```bash
# Print how many characters café has, then how many bytes it takes once encoded as UTF-8
python3 -c "print(len('café'), len('café'.encode('utf-8')))"
```

```text
4 5
```

That difference between characters and bytes matters any time a program checks a length, sets a limit or compares strings.

### Encodings for carrying data

Two more encodings come up constantly in security work. Neither one hides anything; they exist to carry bytes safely through systems that only accept certain characters.

**Percent-encoding** is how web addresses carry characters that can't appear in them directly. RFC 3986, the standard for web addresses, says a byte is written as a percent sign followed by its two hex digits, so a space becomes `%20`. Capital and small hex letters mean the same thing: `%2f` and `%2F` are both "/".

**Base64** turns any bytes into text made from 64 safe characters. RFC 4648 explains the method: it takes the data three bytes (24 bits) at a time and writes each group as four characters, each standing for 6 bits, padding the end with `=` when needed. The 64 characters are A to Z, a to z, 0 to 9, `+` and `/`, so a run of letters and digits with no spaces, sometimes ending in one or two `=`, is a hint that you're looking at Base64.

**Linux**

```bash
# Encode the nine bytes of Northstar as Base64 text
printf 'Northstar' | base64
```

```text
Tm9ydGhzdGFy
```

Nine bytes became twelve characters, with no `=` needed because nine divides evenly by three. Adding `-d` (decode) reverses it. The `; echo` at the end only prints a line break, so the result sits on its own line.

**Linux**

```bash
# Decode (-d) the Base64 text back to the original; echo only adds a line break after it
printf 'Tm9ydGhzdGFy' | base64 -d; echo
```

```text
Northstar
```

RFC 4648's security section makes a point every analyst should remember: Base64 only hides data from a casual glance. It provides no confidentiality. Anyone can decode it in one step, so a password in Base64 is a password in plain sight.

### Why encodings matter to defenders

A filter can only block what it recognizes. If it checks for the text `../` but the attacker sends `%2e%2e%2f`, the filter sees different characters, while the web server later decodes them back into `../`. The fix is to decode input into one standard form before checking it, and to check it again at the point where it's used.

UTF-8 itself has a history here. RFC 3629 describes how an invalid, overlong way of writing a character let attackers disguise the ".." in a path, and notes this was used by a virus attacking web servers in 2001. The RFC's example is the two bytes `c0 ae`, an illegal two-byte way of writing the one-byte "." (`2e`). That's why the standard requires programs to reject invalid UTF-8 rather than quietly decode it.

### Endianness

A value bigger than one byte, such as a 4-byte number, has to be stored in some order. **Endianness** is that order. The most significant byte is the one worth the most, like the leftmost digit of a written number: in `0x0A000001` it's `0a`. The least significant byte is the one worth the least: here, `01`. There are two orders:

- **Big-endian** stores the most significant byte first, the way you write numbers on paper.
- **Little-endian** stores the least significant byte first.

Neither is "right." The x86-64 processors from Intel and AMD that run most PCs use little-endian, and you can ask any machine which order it uses:

**Linux**

```bash
# Print this computer's byte order (little or big endian)
python3 -c "import sys; print(sys.byteorder)"
```

```text
little
```

That output is from the x86-64 Linux system used for every command in this lesson. The core internet protocols you'll meet in Module 4 send multi-byte numbers, such as addresses and lengths, in big-endian order, which is why big-endian is also called **network byte order**. It's a convention, not a law: some protocols carried on top of them, such as the SMB file-sharing protocol that Windows uses, send their numbers little-endian. Check the protocol's specification before you read a value. Python's documentation states this directly: network byte order is always big-endian.

Here is the same 4-byte number, `0x0A000001`, stored both ways. (You'll see in a later module that this number is how a computer stores the IP address 10.0.0.1.)

**Linux**

```bash
# Pack the number 0x0A000001 as 4 bytes, first little-endian ('<I') then big-endian ('>I'), and print each in hex
python3 -c "import struct; print(struct.pack('<I', 0x0A000001).hex(' ')); print(struct.pack('>I', 0x0A000001).hex(' '))"
```

```text
01 00 00 0a
0a 00 00 01
```

In Python's `struct` module, `<` means little-endian, `>` means big-endian and `I` means a 4-byte unsigned number (unsigned means it can't be negative). `struct.pack` turns the number into bytes in the order you name, and `.hex(' ')` prints those bytes as hex with a space between them. Same value, same four bytes, opposite order. Read the little-endian line as big-endian by mistake and you get `0x0100000A`, a completely different number.

The picture lays out those two output lines as bytes at offsets 0 to 3.

![The number 0x0A000001 stored in four bytes. Little-endian, the order x86-64 processors use, puts 01 00 00 0a at offsets 0 to 3; big-endian, the network byte order, puts 0a 00 00 01. The most significant byte, 0a, and the least significant, 01, swap ends.](assets/02-01-byte-order.svg)

File formats record which order they use. In the ELF example, the sixth byte was `01`. The ELF manual page says that byte gives the data encoding, and that the value for little-endian is called ELFDATA2LSB. The ELF specification gives ELFDATA2LSB the number 1 and the big-endian value, ELFDATA2MSB, the number 2. So that `01` means the rest of that program file is little-endian, as you'd expect for software built for an Intel or AMD processor.

### Worked example: decoding the portal attack

Back to the request from the start of the lesson:

```text
GET /files?name=%2e%2e%2f%2e%2e%2fetc%2fpasswd
```

1. **Spot the encoding.** Percent signs followed by two hex digits: percent-encoding.
2. **Decode each byte by hand.** `2e` is 46 in decimal, the ASCII code for ".". `2f` is 47, the code for "/". So `%2e%2e%2f` is `../`.
3. **Confirm with a tool.**

**Linux**

```bash
# Decode the percent-encoded text (%2e is ".", %2f is "/") to see what path the request really asked for
python3 -c "import urllib.parse; print(urllib.parse.unquote('%2e%2e%2f%2e%2e%2fetc%2fpasswd'))"
```

```text
../../etc/passwd
```

4. **Interpret it.** `../` means "go up one folder." The request asks the portal to climb out of its files folder and return `/etc/passwd`, a Linux file listing user accounts. That's an attempt to read files the portal was never meant to serve. You'll study this attack class, and how to stop it, in the web security module.
5. **Write the finding precisely.** "Request contained percent-encoded `../../etc/passwd`" is useful. "Weird characters in the log" isn't.

### Check your understanding

4. How many bytes does UTF-8 use for the letter "A", and why is plain English text identical in ASCII and UTF-8?
5. A developer stored a database password Base64-encoded and calls the file safe. Explain to them why it isn't.
6. Explain to a classmate, step by step, how to read the little-endian bytes `2c 01 00 00` as a hex value and a decimal number.

## Common mistakes

**Reading hex as decimal.** "10" in a hex dump is sixteen, not ten. Always check whether a number is hex; when you write one, mark it with `0x` so nobody else misreads it.

**Treating encoding as encryption.** Base64 and percent-encoding are reversible by anyone with no key. Finding a secret in Base64 means the secret is exposed, and reporting it as "encrypted" understates the problem.

**Trusting the file name.** Extensions are just part of the name and anyone can change them. The file signature in the first bytes tells you what a file really is.

**Assuming one byte per character.** In UTF-8, many characters take two to four bytes. Code that limits or compares lengths without knowing whether it's counting characters or bytes can be fooled.

**Reading bytes in the wrong order.** Before interpreting a multi-byte value in a dump, find out whether the format is little-endian or big-endian. Numbers in the core internet protocols are big-endian; data from a PC's memory or a Windows file is usually little-endian. Tools can trip you too: the `hexdump` command with no options prints two-byte units in your machine's byte order, so on a PC each pair of bytes looks swapped. Use `xxd` or `hexdump -C` to see bytes in the order they're stored.

## Try it

This exercise takes about 35 minutes. Work each part on paper first, then run the command to check yourself. Every command here only reads or prints; none changes your system. If a command prints an error instead of a result, compare it character by character with the one shown: a missing quote is the usual cause.

**Part 1: Convert between decimal, binary and hex.**

- **Purpose:** Practise the conversions you'll do every time you read a dump.
- **Do:** On paper, convert decimal 255 and 172 to binary and to hex. Then convert hex `0x3C` to decimal. Check all five values with one command:

**Linux**

```bash
# Check your paper conversions: 255 and 172 in binary and hex, and hex 3c as a decimal number
python3 -c "print(bin(255), hex(255), bin(172), hex(172), int('3c', 16))"
```

```text
0b11111111 0xff 0b10101100 0xac 60
```

- **Expected:** Five values on one line, in the order binary, hex, binary, hex, decimal, matching your paper answers. Python prints hex letters in lowercase, which means the same thing.
- **If it differs:** Redo the subtraction steps from "Binary: counting with two digits" and check that your eight bits add back up to the number. For `0x3C`, remember that the left digit counts 16s.

**Part 2: Read a hex dump.**

- **Purpose:** Practise finding the offset, the bytes and the text in a dump, including one longer than a single line.
- **Do:** The dump below holds a short message. Cover the right-hand column and decode the first three bytes on paper. To look up a byte, start from the anchors in "Character encodings" and count, or check it with `python3 -c "print(chr(0x4e))"`, which prints the character whose code is `4e`.

```text
00000000: 4e6f 7274 6873 7461 72                   Northstar
```

Then make a dump that runs onto a second line:

**Linux**

```bash
# Show the bytes of this text in hex, 16 bytes per row
printf 'Northstar Research portal log' | xxd
```

```text
00000000: 4e6f 7274 6873 7461 7220 5265 7365 6172  Northstar Resear
00000010: 6368 2070 6f72 7461 6c20 6c6f 67         ch portal log
```

Answer three questions from it. What offset does the second line start at? What is that offset in decimal? Which byte sits at that offset, and which character is it?

- **Expected:** Two lines. Each starts with an offset and a colon, and the text column on the right shows the message split across the two lines.
- **If it differs:** One line only means the text you typed was shorter than the one shown. Bytes in a different layout mean an option was added to `xxd`; run it with none.

**Part 3: Identify files by their signatures.**

- **Purpose:** Practise checking what a file really is from its first bytes, the check you'd run on any suspicious attachment.
- **Do:** Dump the first four bytes of the `bash` program, then dump the eight-byte PNG signature. In the second command, `\x89` tells `printf` to output the single byte `89`, and `\r`, `\n` and `\x1a` are three more bytes that aren't printable text.

**Linux**

```bash
# Show the first 4 bytes of /bin/bash in hex (its file signature)
head -c 4 /bin/bash | xxd
```

```text
00000000: 7f45 4c46                                .ELF
```

**Linux**

```bash
# Write the 8-byte PNG signature (\x89 means the byte 89 in hex) and show it in hex
printf '\x89PNG\r\n\x1a\n' | xxd
```

```text
00000000: 8950 4e47 0d0a 1a0a                      .PNG....
```

For each dump, say which format the signature belongs to and which bytes show as dots in the text column. Then write a one-sentence finding for this case: a file named `holiday.png` begins with the bytes `7f 45 4c 46`.

- **Expected:** The first dump shows the four bytes `7f 45 4c 46`. The second shows the eight bytes `89 50 4e 47 0d 0a 1a 0a`, with "PNG" readable in the text column and dots around it.
- **If it differs:** If the second dump starts with `5c` (the code for a backslash) instead of `89`, your shell printed the backslashes as text. Run the command in the default Ubuntu terminal, which uses the bash shell.

**Part 4: Count characters and bytes in UTF-8.**

- **Purpose:** See for yourself that characters and bytes are different counts, which is the root of many length-check bugs.
- **Do:** RFC 3629 gives these seven bytes as an example of UTF-8 text: `41 e2 89 a2 ce 91 2e`. On paper, use the rule that bytes from `00` to `7f` are plain ASCII to mark the ASCII bytes and name their characters. The RFC says the sequence is four characters. How many characters do the remaining bytes hold? Check the two counts:

**Linux**

```bash
# Build seven bytes from hex digits, then print the byte count and the character count once decoded as UTF-8
python3 -c "b = bytes.fromhex('41e289a2ce912e'); print(len(b), len(b.decode('utf-8')))"
```

```text
7 4
```

`bytes.fromhex` builds the seven bytes from their hex digits, `.decode('utf-8')` turns bytes into characters, and `len` counts whatever it's given.

- **Expected:** Two numbers on one line: the count of bytes, then the count of characters. The first is larger.
- **If it differs:** An error that mentions `utf-8` means a hex digit was mistyped, so the bytes are no longer valid UTF-8. Python refuses to decode them, which is the strict behaviour RFC 3629 requires.

**Part 5: Decode a double-encoded attack string.**

- **Purpose:** Practise decoding a log entry one layer at a time and explaining why the layers matter to a filter.
- **Do:** This entry appears in a log: `/download?file=%252e%252e%252fconfig.txt`. On paper, decode it once. `25` is the ASCII code for the percent sign itself. Then decode your result a second time. Write down both results and one sentence on why a filter that decodes only once would miss the attack. Check both decodes:

**Linux**

```bash
# Percent-decode the text once, then twice, to see what a double-encoded path hides
python3 -c "import urllib.parse as u; s='%252e%252e%252fconfig.txt'; print(u.unquote(s)); print(u.unquote(u.unquote(s)))"
```

```text
%2e%2e%2fconfig.txt
../config.txt
```

- **Expected:** Two lines: the string after one decode, then after two. Only the second contains `../`.
- **If it differs:** If your first paper decode already shows `../`, you decoded `%25` and then carried on decoding the result in the same pass. Decode each `%` and its two digits once only, left to right.

**Part 6: Write and read a value in both byte orders.**

- **Purpose:** Practise the byte-order step you'll need before reading any multi-byte number in a dump.
- **Do:** On paper, write the number `0x0000C0A8` as four bytes in little-endian order, then in big-endian order. Next, read the four bytes `10 27 00 00` as a little-endian number and give its value in hex and in decimal. Check all three:

**Linux**

```bash
# Pack 0x0000C0A8 little-endian then big-endian and print both in hex; then read the bytes 10 27 00 00 as a little-endian number
python3 -c "import struct; print(struct.pack('<I', 0x0000C0A8).hex(' ')); print(struct.pack('>I', 0x0000C0A8).hex(' ')); print(struct.unpack('<I', bytes.fromhex('10270000'))[0])"
```

```text
a8 c0 00 00
00 00 c0 a8
10000
```

`struct.unpack` is the reverse of `struct.pack`: it reads four bytes as a number in the order you name. The `[0]` picks that one number out of the result.

- **Expected:** Three lines: the little-endian bytes, the big-endian bytes, then one decimal number.
- **If it differs:** If your two byte lines are swapped, reread the definitions in "Endianness": little-endian puts the least significant byte first. If your decimal value is far too large, you read `10 27 00 00` left to right without reversing it.

**Part 7: Decode Base64 and judge it.**

- **Purpose:** Prove to yourself that Base64 protects nothing.
- **Do:** A configuration file holds the string `cGFzc3dvcmQx`. Decode it, then write one sentence on why Base64 isn't a safe way to store what you find.

**Linux**

```bash
# Decode (-d) this Base64 text; echo adds a line break after the result
printf 'cGFzc3dvcmQx' | base64 -d; echo
```

```text
password1
```

- **Expected:** One short line of readable text.
- **If it differs:** A message saying the input is invalid means a character was mistyped. Base64 is case-sensitive, so `c` and `C` stand for different values.

## Summary

- A bit is a 0 or 1; a byte is eight bits and holds a value from 0 to 255.
- Binary is base 2 and hexadecimal is base 16; one hex digit is four bits, so one byte is two hex digits.
- Hex dumps show raw bytes with offsets and a text column, and file signatures in the first bytes reveal a file's real type.
- A character encoding maps characters to bytes; ASCII uses one byte, and UTF-8 uses one to four bytes while matching ASCII for English text.
- Percent-encoding and Base64 carry bytes through systems safely, but provide no secrecy.
- Filters must decode input before checking it, or encoded attacks slip through.
- Endianness is byte order: little-endian on Intel and AMD x86-64 processors, big-endian in the core internet protocols.

### Key terms

- **Bit:** A single binary digit, 0 or 1.
- **Byte:** Eight bits; the basic unit computers use to store data, holding a value from 0 to 255.
- **Binary:** The base-2 number system, which uses only the digits 0 and 1.
- **Hexadecimal:** The base-16 number system, using 0 to 9 and A to F; one hex digit represents four bits.
- **Hex dump:** A display of raw bytes as hexadecimal, usually with offsets and a readable-text column.
- **Offset:** The position of a byte within data, counted from 0.
- **File signature:** A fixed byte sequence at the start of a file that identifies its format.
- **Character encoding:** A rule that maps characters to byte values and back.
- **ASCII:** An encoding that maps English letters, digits, punctuation and control codes to the values 0 to 127.
- **Unicode:** A standard that assigns a number (code point) to characters from nearly every writing system.
- **UTF-8:** The most common Unicode encoding, using one to four bytes per character and matching ASCII for English text.
- **Percent-encoding:** The web address encoding that writes a byte as a percent sign followed by two hex digits.
- **Base64:** An encoding that represents any bytes using 64 text characters, 6 bits per character.
- **Endianness:** The order in which the bytes of a multi-byte value are stored.
- **Network byte order:** Big-endian byte order, the order the core internet protocols use for multi-byte numbers.

## Check your answers

1. **37 is 00100101 in binary and 0x25 in hex.** 32 fits (5 left), 16 and 8 don't, 4 fits (1 left), 2 doesn't, 1 fits. That's 00100101. Split it into 0010 and 0101: 2 and 5, so 0x25.
2. **Because one hex digit is exactly four bits, and a byte is eight bits.** Two hex digits cover all 256 values, from `00` to `ff`.
3. **It's a Linux program (ELF file), not a picture.** The first four bytes match the ELF signature. A program disguised as an image is a classic way to trick someone into running it, so the mismatch is itself a warning sign.
4. **One byte, `41`.** UTF-8 stores every ASCII character as the same single byte it has in ASCII, so text made only of ASCII characters is byte-for-byte identical in both.
5. **Base64 isn't protection.** Anyone can decode it in one step with no key, and RFC 4648 says it provides no confidentiality. The password should be treated as exposed and stored properly.
6. **0x0000012C, which is 300.** Little-endian stores the least significant byte first, so reverse the bytes to read them: `00 00 01 2c`. 0x12C is 1 times 256 plus 2 times 16 plus 12, which is 300.

**Try it answers.**

1. 255 is 11111111 and 0xFF. 172 is 10101100 and 0xAC (128 + 32 + 8 + 4). 0x3C is 3 times 16 plus 12, which is 60.
2. The bytes spell "Northstar". The first three are `4e` = 78 = "N", `6f` = 111 = "o", `72` = 114 = "r". In the longer dump, the second line starts at offset `00000010`, which is 16 in decimal, because `xxd` puts 16 bytes on a line. The byte at that offset is `63`, the "c" in "Research": counting from 0, it's the 17th character of the message.
3. `/bin/bash` begins with `7f 45 4c 46`, the ELF signature, so it's compiled Linux code; the first byte shows as a dot. The second dump is the PNG signature, `89 50 4e 47 0d 0a 1a 0a`. Only `50 4e 47` ("PNG") is printable, so the other five bytes show as dots. A precise finding: "File `holiday.png` begins with the ELF signature `7f 45 4c 46`, so it is compiled Linux code, not an image."
4. Seven bytes, four characters. `41` ("A") and `2e` (".") are below `80`, so they're plain ASCII. The other five bytes are all `80` or higher and hold the remaining two characters, one of three bytes and one of two. A length check that counts bytes sees 7; one that counts characters sees 4.
5. `%25` is the percent sign, so the first decode gives `%2e%2e%2fconfig.txt` and the second gives `../config.txt`, as the real run printed. A filter that decodes once sees no `../` and lets the request through; if the application decodes again later, it fetches `config.txt` from the folder above the one the download feature is meant to serve. Decode to one standard form before checking.
6. Little-endian: `a8 c0 00 00`. Big-endian: `00 00 c0 a8`. For `10 27 00 00`, reverse the bytes to read them: `00 00 27 10`, which is 0x00002710. That's 2 times 4096 plus 7 times 256 plus 1 times 16, which is 10000.
7. It decodes to `password1`. Anyone who sees the stored string can decode it the same way, with no key, so Base64 provides no protection.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it. Every command in this lesson was re-run on WSL2 Ubuntu 24.04 (Python 3.12) as the user `learner` on November 8, 2026, with the same output.


- IETF, [RFC 3629: UTF-8, a transformation format of ISO 10646](https://www.rfc-editor.org/rfc/rfc3629) (1 to 4 bytes per character, ASCII compatibility, security considerations).
- IETF, [RFC 3986: Uniform Resource Identifier (URI): Generic Syntax](https://www.rfc-editor.org/rfc/rfc3986), section 2.1 (percent-encoding).
- IETF, [RFC 4648: The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648) (Base64 method and security considerations).
- Python documentation, [struct: Interpret bytes as packed binary data](https://docs.python.org/3/library/struct.html) (byte order characters; network byte order is big-endian).
- Linux man-pages project, [elf(5)](https://man7.org/linux/man-pages/man5/elf.5.html) (ELF magic number and data encoding byte).
- Ubuntu Manpage, [xxd - make a hex dump or do the reverse](https://manpages.ubuntu.com/manpages/noble/en/man1/xxd.1.html) (16 bytes per line and groups of two bytes by default).
- IETF, [RFC 20: ASCII format for Network Interchange](https://www.rfc-editor.org/rfc/rfc20) (the ASCII code table).
- W3C, [Portable Network Graphics (PNG) Specification (Third Edition)](https://www.w3.org/TR/png-3/), section 5.2 (PNG signature).
- IETF, [RFC 1700: Assigned Numbers](https://www.rfc-editor.org/rfc/rfc1700), "Data Notations" (internet protocol documentation pictures data in big-endian order).
- Microsoft Learn, [[MS-SMB2]: Message Syntax](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/6eaf6e75-9c23-4eda-be99-c9223c60b181) (SMB 2 multi-byte fields are sent in little-endian order).
- System V Application Binary Interface, [ELF Header](https://www.sco.com/developers/gabi/latest/ch4.eheader.html) (numeric values of the class and data encoding bytes).
- Linux man-pages project, [hexdump(1)](https://man7.org/linux/man-pages/man1/hexdump.1.html) (default output uses two-byte units in the system's native byte order; `-C` is byte-order independent).
- Further reading: [The Unicode Standard, Version 18.0, Chapter 2: General Structure](https://www.unicode.org/versions/Unicode18.0.0/core-spec/chapter-2/), section 2.5, for how code points and the UTF-8, UTF-16 and UTF-32 encoding forms fit together.

---

[Module 2 overview](00_Module_overview.md)

Next: [CPU, memory and storage](02-02_hardware-basics.md) (Lesson 2.2)
