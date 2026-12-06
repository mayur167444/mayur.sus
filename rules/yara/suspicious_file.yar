
rule Mayur_SUS_Test_Detection
{
    meta:
        author = "Mayur"
        description = "Detects a harmless SOC lab test marker"
        purpose = "Educational testing"

    strings:
        $marker = "MAYUR_SUS_TEST_MARKER"

    condition:
        $marker
}
