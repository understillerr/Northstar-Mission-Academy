rule Paperkite_stand_in
{
    meta:
        description = "Two whole paperkite names and the check-in path, in clear or XORed, ELF only"
        source = "FAKE analysis note, Lesson 26.7"
    strings:
        $name1 = "paperkite.readConfig"
        $name2 = "paperkite.packNote"
        $name3 = "paperkite.pickHour"
        $long = "Batch"
        $path = "/fake-kite/v1/note" xor
    condition:
        uint32(0) == 0x464C457F and $path and 2 of ($name*) and not $long
}
