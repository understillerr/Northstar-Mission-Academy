rule Paperkite_stand_in
{
    meta:
        description = "Two whole paperkite names and the check-in path, in clear or XORed, ELF only"
        source = "FAKE analysis note, Lesson 26.7"
    strings:
        $elf = { 7F 45 4C 46 }
        $name1 = "paperkite.readConfig" fullword
        $name2 = "paperkite.packNote" fullword
        $name3 = "paperkite.pickHour" fullword
        $path = "/fake-kite/v1/note" xor
    condition:
        $elf and $path and 2 of ($name*)
}
