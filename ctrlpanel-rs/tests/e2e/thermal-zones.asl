/*
 * Three ACPI thermal zones for e2e-temps.sh, added to a QEMU VM with
 *   iasl thermal-zones.asl && CTRLPANEL_VM_ACPI=thermal-zones.aml qemu_vm.py boot ...
 * The kernel's ACPI thermal driver makes each a thermal zone of type acpitz with its trip
 * points, and an acpitz hwmon device with one tempN_input and tempN_crit per zone
 * (drivers/acpi/thermal.c, drivers/thermal/thermal_hwmon.c).
 *
 * Temperatures are in tenths of a kelvin: 2732 + 10 x Celsius. No zone is at or over its
 * critical trip point: there the kernel shuts the machine down.
 *
 *   TZ00  45 C  passive 85 (with _PSL), hot 95, critical 105   good
 *   TZ01  78 C  hot 85, critical 100                           warm (10 under hot)
 *   TZ02  90 C  hot 85, critical 100                           hot
 */
DefinitionBlock ("thermal-zones.aml", "SSDT", 2, "CTRLP", "THERMAL", 0x00000001)
{
    External (\_SB.CPUS.C000, DeviceObj)

    Scope (\_TZ)
    {
        ThermalZone (TZ00)
        {
            Method (_TMP, 0, Serialized) { Return (3182) }
            Method (_CRT, 0, Serialized) { Return (3782) }
            Method (_HOT, 0, Serialized) { Return (3682) }
            Method (_PSV, 0, Serialized) { Return (3582) }
            Name (_PSL, Package () { \_SB.CPUS.C000 })
            Name (_TC1, 4)
            Name (_TC2, 3)
            Name (_TSP, 600)
        }

        ThermalZone (TZ01)
        {
            Method (_TMP, 0, Serialized) { Return (3512) }
            Method (_CRT, 0, Serialized) { Return (3732) }
            Method (_HOT, 0, Serialized) { Return (3582) }
        }

        ThermalZone (TZ02)
        {
            Method (_TMP, 0, Serialized) { Return (3632) }
            Method (_CRT, 0, Serialized) { Return (3732) }
            Method (_HOT, 0, Serialized) { Return (3582) }
        }
    }
}
