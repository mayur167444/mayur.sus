rule MAYUR_SUS_Test_Detection
{
    meta:
        description = "Test rule for MAYUR.SUS lab"
        author = "MAYUR.SUS"

    strings:
        $test = "MAYUR_SUS_TEST_STRING"

    condition:
        $test
}