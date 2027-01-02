rule Paperkite_stand_in
{
    meta:
        description = "Two whole paperkite names and the check-in path, in clear or XORed, ELF only"
        source = "FAKE analysis note, Lesson 26.7"
    strings:
        $name1 = "paperkite.readConfig" fullword
        $name2 = "paperkite.packNote" fullword
        $name3 = "paperkite.pickHour" fullword
        $path = "/fake-kite/v1/note" xor
    condition:
        filesize < 7MB and uint32(0) == 0x464C457F and $path and 2 of ($name*)
}
