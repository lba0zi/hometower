package discovery

import "strings"

// ouiVendors is a curated built-in table of the most common home and office
// MAC OUI prefixes. It needs no external file and no network lookup, so
// vendor identification works offline and stays deterministic.
//
// Keys are the first three MAC octets as six upper case hexadecimal digits.
var ouiVendors = map[string]string{
	// Apple
	"000393": "Apple", "000A27": "Apple", "000A95": "Apple", "000D93": "Apple",
	"001124": "Apple", "001451": "Apple", "0016CB": "Apple", "0017F2": "Apple",
	"0019E3": "Apple", "001B63": "Apple", "001CB3": "Apple", "001D4F": "Apple",
	"001E52": "Apple", "001EC2": "Apple", "001FF3": "Apple", "0021E9": "Apple",
	"002241": "Apple", "002312": "Apple", "0023DF": "Apple", "002500": "Apple",
	"0025BC": "Apple", "002608": "Apple", "00264A": "Apple", "0026B0": "Apple",
	"0026BB": "Apple", "003065": "Apple", "003EE1": "Apple", "0050E4": "Apple",
	"0056CD": "Apple", "006171": "Apple", "006D52": "Apple", "008865": "Apple",
	"00B362": "Apple", "00C610": "Apple", "00CDFE": "Apple", "00F4B9": "Apple",
	"040CCE": "Apple", "041552": "Apple", "042665": "Apple", "04489A": "Apple",
	"0452F3": "Apple", "0469F8": "Apple", "04D3CF": "Apple", "04F13E": "Apple",
	"086698": "Apple", "0C3021": "Apple", "0C3E9F": "Apple", "0C4DE9": "Apple",
	"0C771A": "Apple", "0CBC9F": "Apple", "101C0C": "Apple", "1040F3": "Apple",
	"1093E9": "Apple", "109ADD": "Apple", "10DDB1": "Apple", "14109F": "Apple",
	"14205E": "Apple", "145A05": "Apple", "148FC6": "Apple", "1499E2": "Apple",
	"3C22FB": "Apple", "6C709F": "Apple", "7CC3A1": "Apple", "8863DF": "Apple",
	"9801A7": "Apple", "9C207B": "Apple", "A4D18C": "Apple", "DCA4CA": "Apple",
	"F01898": "Apple", "F0DBE2": "Apple",

	// Microsoft
	"0003FF": "Microsoft", "000D3A": "Microsoft", "00125A": "Microsoft", "00155D": "Microsoft",
	"0017FA": "Microsoft", "002248": "Microsoft", "0025AE": "Microsoft", "0050F2": "Microsoft",
	"281878": "Microsoft", "3C8375": "Microsoft", "485073": "Microsoft", "6045BD": "Microsoft",
	"7C1E52": "Microsoft", "985FD3": "Microsoft", "B831B5": "Microsoft",

	// Intel
	"0002B3": "Intel", "000347": "Intel", "000423": "Intel", "000CF1": "Intel",
	"000E0C": "Intel", "000E35": "Intel", "001111": "Intel", "0012F0": "Intel",
	"001320": "Intel", "0013CE": "Intel", "0013E8": "Intel", "001500": "Intel",
	"00166F": "Intel", "001676": "Intel", "0016EA": "Intel", "0016EB": "Intel",
	"0018DE": "Intel", "0019D2": "Intel", "001B21": "Intel", "001B77": "Intel",
	"001CBF": "Intel", "001DE0": "Intel", "001E64": "Intel", "6C9466": "Intel",
	"88532E": "Intel",

	// Realtek
	"00E04C": "Realtek", "FC934E": "Realtek",

	// Qualcomm
	"00037F": "Qualcomm", "001374": "Qualcomm", "00A0C6": "Qualcomm", "00B052": "Qualcomm",
	"649C81": "Qualcomm", "88124E": "Qualcomm", "8CFDF0": "Qualcomm", "A0BD71": "Qualcomm",

	// MediaTek
	"000A00": "MediaTek", "000B66": "MediaTek", "000C43": "MediaTek", "000CE7": "MediaTek",
	"0017A5": "MediaTek", "001B74": "MediaTek", "0020F9": "MediaTek", "00907A": "MediaTek",
	"80A796": "MediaTek",

	// Broadcom
	"0005B5": "Broadcom", "000AF7": "Broadcom", "000DB6": "Broadcom", "001018": "Broadcom",
	"001BE9": "Broadcom", "00620B": "Broadcom", "043201": "Broadcom", "D40129": "Broadcom",

	// Dell
	"00065B": "Dell", "000874": "Dell", "000BDB": "Dell", "000D56": "Dell",
	"001143": "Dell", "00123F": "Dell", "001372": "Dell", "001422": "Dell",
	"00188B": "Dell", "001AA0": "Dell", "001C23": "Dell", "001D09": "Dell",
	"001E4F": "Dell", "001EC9": "Dell", "002170": "Dell", "00219B": "Dell",
	"002219": "Dell", "0023AE": "Dell", "0024E8": "Dell", "002564": "Dell",
	"0026B9": "Dell", "141877": "Dell", "180373": "Dell", "C8F750": "Dell",

	// Lenovo
	"00061B": "Lenovo", "0012FE": "Lenovo", "001A6B": "Lenovo", "001E37": "Lenovo",
	"0021CC": "Lenovo", "002267": "Lenovo", "002324": "Lenovo", "005907": "Lenovo",
	"006201": "Lenovo", "00B8B6": "Lenovo", "089E01": "Lenovo", "1078D2": "Lenovo",
	"24DA9B": "Lenovo", "60BEB5": "Lenovo", "A48CDB": "Lenovo", "F4F1E1": "Lenovo",

	// HP
	"0001E6": "HP", "0001E7": "HP", "0004EA": "HP", "000802": "HP",
	"000A57": "HP", "001083": "HP", "001321": "HP", "001438": "HP",
	"001560": "HP", "001635": "HP", "001708": "HP", "0017A4": "HP",
	"001871": "HP", "0019BB": "HP", "001A4B": "HP", "001B78": "HP",
	"001CC4": "HP", "001E0B": "HP", "002264": "HP", "002481": "HP",
	"40B034": "HP", "9457A5": "HP", "BC0FF3": "HP", "E83935": "HP",

	// ASUS
	"000C6E": "ASUS", "000EA6": "ASUS", "00112F": "ASUS", "0013D4": "ASUS",
	"0015F2": "ASUS", "001731": "ASUS", "0018F3": "ASUS", "001A92": "ASUS",
	"001D60": "ASUS", "001FC6": "ASUS", "002215": "ASUS", "002354": "ASUS",
	"00248C": "ASUS", "002618": "ASUS", "04D4C4": "ASUS", "08606E": "ASUS",
	"0C9D92": "ASUS", "10BF48": "ASUS", "14DDA9": "ASUS", "1831BF": "ASUS",
	"1C872C": "ASUS", "20CF30": "ASUS", "4CEDFB": "ASUS", "7C10C9": "ASUS",

	// Acer
	"0000E2": "Acer", "000124": "Acer", "001F59": "Acer", "006067": "Acer",
	"00A060": "Acer", "1806FF": "Acer", "C09879": "Acer", "DC663A": "Acer",

	// TP-Link
	"000AEB": "TP-Link", "001478": "TP-Link", "00180A": "TP-Link", "001A8C": "TP-Link",
	"001D0F": "TP-Link", "001E58": "TP-Link", "002127": "TP-Link", "0023CD": "TP-Link",
	"002586": "TP-Link", "002719": "TP-Link", "003192": "TP-Link", "0C8063": "TP-Link",
	"0C8268": "TP-Link", "18A6F7": "TP-Link", "1C3BF3": "TP-Link", "1C61B4": "TP-Link",
	"30B5C2": "TP-Link", "3C46D8": "TP-Link", "50C7BF": "TP-Link", "60CF84": "TP-Link",
	"7C8BCA": "TP-Link", "98DED0": "TP-Link", "C4E984": "TP-Link", "EC086B": "TP-Link",

	// Mercury
	"00271C": "Mercury", "004BF3": "Mercury", "005CC2": "Mercury", "044BA5": "Mercury",
	"085DDD": "Mercury", "0C96CD": "Mercury", "10634B": "Mercury", "1C60DE": "Mercury",

	// FAST
	"005A39": "FAST", "005C86": "FAST", "0CD86C": "FAST", "180EAC": "FAST",
	"38019F": "FAST",

	// Xiaomi
	"009EC8": "Xiaomi", "04CF8C": "Xiaomi", "0C1DAF": "Xiaomi", "102AB3": "Xiaomi",
	"14F65A": "Xiaomi", "185936": "Xiaomi", "2082C0": "Xiaomi", "286C07": "Xiaomi",
	"28E31F": "Xiaomi", "2CD066": "Xiaomi", "34CE00": "Xiaomi", "38A4ED": "Xiaomi",
	"4C49E3": "Xiaomi", "50642B": "Xiaomi", "584498": "Xiaomi", "64CC2E": "Xiaomi",
	"68DFDD": "Xiaomi", "7451BA": "Xiaomi", "7C1DD9": "Xiaomi", "98FAE3": "Xiaomi",

	// Huawei
	"001882": "Huawei", "001E10": "Huawei", "002568": "Huawei", "00259E": "Huawei",
	"00464B": "Huawei", "00E0FC": "Huawei", "04BD70": "Huawei", "0819A6": "Huawei",
	"0C37DC": "Huawei", "104780": "Huawei", "10C3AB": "Huawei", "10C61F": "Huawei",
	"1C1D67": "Huawei", "202BC1": "Huawei", "283152": "Huawei", "2C55D3": "Huawei",
	"30D17E": "Huawei", "4C1FCC": "Huawei", "5C07A6": "Huawei",
	"786A89": "Huawei", "84A8E4": "Huawei", "BC7670": "Huawei", "F4631F": "Huawei",

	// Honor
	"00A307": "Honor", "047975": "Honor", "0884FB": "Honor", "08E021": "Honor",
	"0CB789": "Honor", "0CB983": "Honor", "1461A4": "Honor", "1CC992": "Honor",

	// OPPO
	"0022DE": "OPPO", "00CAE0": "OPPO", "042405": "OPPO", "04DBD9": "OPPO",
	"084ACF": "OPPO", "08DD03": "OPPO", "0C938F": "OPPO", "0CBD75": "OPPO",
	"1016B1": "OPPO", "1071FA": "OPPO", "2C5BB8": "OPPO", "4C1A3D": "OPPO",

	// vivo
	"009CC0": "vivo", "041FB8": "vivo", "0823B2": "vivo", "087F98": "vivo",
	"08B3AF": "vivo", "08FA79": "vivo", "0C20D3": "vivo", "14DD9C": "vivo",
	"449EF9": "vivo", "DC1AC5": "vivo",

	// OnePlus
	"2CA7EF": "OnePlus", "30BB7D": "OnePlus", "4801C5": "OnePlus", "487412": "OnePlus",
	"4C4FEE": "OnePlus",

	// Samsung
	"0007AB": "Samsung", "0012FB": "Samsung", "001377": "Samsung", "001599": "Samsung",
	"0015B9": "Samsung", "001632": "Samsung", "0017C9": "Samsung", "0017D5": "Samsung",
	"0018AF": "Samsung", "001A8A": "Samsung", "001C43": "Samsung", "001D25": "Samsung",
	"002119": "Samsung", "002339": "Samsung", "002454": "Samsung", "002490": "Samsung",
	"08FC88": "Samsung", "141F78": "Samsung", "3C5A37": "Samsung", "503275": "Samsung",
	"843838": "Samsung", "A0B4A5": "Samsung", "CC07AB": "Samsung", "D0176A": "Samsung",
	"ECE09B": "Samsung",

	// Google
	"001A11": "Google", "00F620": "Google", "04006E": "Google", "04C8B0": "Google",
	"20DFB9": "Google", "30FD38": "Google", "3C5AB4": "Google", "48D6D5": "Google",
	"546009": "Google", "6CADF8": "Google", "94EBCD": "Google", "F4F5D8": "Google",

	// Synology
	"001132": "Synology", "001B2E": "Synology", "9009D0": "Synology",

	// QNAP
	"00089B": "QNAP", "001C42": "QNAP", "245EBE": "QNAP", "E843B6": "QNAP",

	// Raspberry Pi
	"28CDC1": "Raspberry Pi", "B827EB": "Raspberry Pi", "D83ADD": "Raspberry Pi",
	"DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",

	// Espressif
	"18FE34": "Espressif", "240AC4": "Espressif", "24B2DE": "Espressif", "2C3AE8": "Espressif",
	"30AEA4": "Espressif", "3C71BF": "Espressif", "40F520": "Espressif", "483FDA": "Espressif",
	"4C11AE": "Espressif", "5CCF7F": "Espressif", "600194": "Espressif", "807D3A": "Espressif",
	"84CCA8": "Espressif", "8CAAB5": "Espressif",

	// Ubiquiti
	"00156D": "Ubiquiti", "002722": "Ubiquiti", "0418D6": "Ubiquiti", "18E829": "Ubiquiti",
	"245A4C": "Ubiquiti", "24A43C": "Ubiquiti", "44D9E7": "Ubiquiti", "68D79A": "Ubiquiti",
	"74ACB9": "Ubiquiti", "788A20": "Ubiquiti", "802AA8": "Ubiquiti", "9C05D6": "Ubiquiti",

	// Netgear
	"00095B": "Netgear", "0009AB": "Netgear", "000FB5": "Netgear", "00146C": "Netgear",
	"00184D": "Netgear", "001B2F": "Netgear", "001E2A": "Netgear", "00223F": "Netgear",
	"0024B2": "Netgear", "0026F2": "Netgear", "04A151": "Netgear", "78D294": "Netgear",

	// MikroTik
	"000C42": "MikroTik", "085531": "MikroTik", "18FD74": "MikroTik", "2CC81B": "MikroTik",
	"488F5A": "MikroTik", "4C5E0C": "MikroTik", "64D154": "MikroTik", "6C3B6B": "MikroTik",
	"744D28": "MikroTik", "B869F4": "MikroTik", "C4AD34": "MikroTik", "D4CA6D": "MikroTik",

	// H3C
	"000FE2": "H3C", "002389": "H3C", "00BED5": "H3C", "00DDB6": "H3C",
	"0440A9": "H3C", "3C8C40": "H3C", "7C7A3C": "H3C", "846569": "H3C",

	// Ruijie
	"0011AD": "Ruijie", "00749C": "Ruijie", "105F02": "Ruijie", "10823D": "Ruijie",
	"14144B": "Ruijie", "28D0F5": "Ruijie", "300D9E": "Ruijie", "4881D4": "Ruijie",
	"4C4968": "Ruijie", "541651": "Ruijie",

	// Hikvision
	"00BC99": "Hikvision", "040312": "Hikvision", "04EECD": "Hikvision", "083BC1": "Hikvision",
	"085411": "Hikvision", "08A189": "Hikvision", "08CC81": "Hikvision", "0C75D2": "Hikvision",
	"1012FB": "Hikvision", "1868CB": "Hikvision", "188025": "Hikvision", "240F9B": "Hikvision",

	// Dahua
	"08EDED": "Dahua", "14A78B": "Dahua", "202C05": "Dahua", "24526A": "Dahua",
	"30DDAA": "Dahua", "38AF29": "Dahua", "3CE36B": "Dahua", "3CEF8C": "Dahua",

	// Sony
	"00014A": "Sony", "000E07": "Sony", "0013A9": "Sony", "0019C5": "Sony",
	"001A80": "Sony", "001DBA": "Sony", "001EAE": "Sony", "001F5B": "Sony",
	"00219E": "Sony", "581862": "Sony", "8400D2": "Sony", "A8E3EE": "Sony",

	// LG
	"0005C9": "LG", "001C62": "LG", "001E75": "LG", "0021FB": "LG",
	"0022A9": "LG", "002483": "LG", "0025E5": "LG", "0026E2": "LG",
	"00E091": "LG", "1005CA": "LG", "A04F85": "LG", "C0DCAB": "LG",

	// Nintendo
	"0009BF": "Nintendo", "001656": "Nintendo", "0017AB": "Nintendo", "001EA9": "Nintendo",
	"0024F3": "Nintendo", "0025A0": "Nintendo", "34AF2C": "Nintendo", "E84ECE": "Nintendo",

	// Valve
	"001E35": "Valve", "244C07": "Valve", "E0319E": "Valve",

	// Brother
	"001BA9": "Brother", "008077": "Brother", "30055C": "Brother", "3C2AF4": "Brother",

	// Canon
	"000085": "Canon", "001E8F": "Canon", "00BBC1": "Canon", "180CAC": "Canon",
	"2C9EFC": "Canon", "349F7B": "Canon",

	// Epson
	"000048": "Epson", "0026AB": "Epson", "64EB8C": "Epson", "A4EE57": "Epson",
	"AC1826": "Epson", "F8D027": "Epson",

	// Tenda
	"0495E6": "Tenda", "0840F3": "Tenda", "0C8509": "Tenda", "500FF5": "Tenda",
	"502B73": "Tenda", "50DA9E": "Tenda", "58D9D5": "Tenda", "74DDF0": "Tenda",

	// D-Link
	"000D88": "D-Link", "000F3D": "D-Link", "001195": "D-Link", "001346": "D-Link",
	"0015E9": "D-Link", "00195B": "D-Link", "001B11": "D-Link", "001CF0": "D-Link",
	"002191": "D-Link", "0022B0": "D-Link", "6C7220": "D-Link", "ACF1DF": "D-Link",
	"B0C554": "D-Link", "B8A386": "D-Link",

	// Linksys
	"000625": "Linksys", "000C41": "Linksys", "000E08": "Linksys", "001217": "Linksys",
	"001310": "Linksys", "0014BF": "Linksys", "0016B6": "Linksys", "0018F8": "Linksys",
	"001A70": "Linksys", "001C10": "Linksys", "001D7E": "Linksys", "002129": "Linksys",

	// DrayTek
	"001DAA": "DrayTek", "00507F": "DrayTek", "1449BC": "DrayTek",
}

// IsRandomizedMAC reports whether a MAC address or OUI prefix carries the
// IEEE 802 locally administered bit (and is not a multicast address). Modern
// phones and laptops use such randomized private Wi-Fi addresses, which have
// no vendor in any OUI registry.
func IsRandomizedMAC(macOrPrefix string) bool {
	first, ok := firstMACByte(macOrPrefix)
	if !ok {
		return false
	}
	return first&0x02 != 0 && first&0x01 == 0
}

// firstMACByte parses the first octet of a MAC address or OUI prefix.
func firstMACByte(value string) (byte, bool) {
	hex, ok := macHexDigits(value)
	if !ok || len(hex) < 2 {
		return 0, false
	}
	hi, ok := hexNibble(hex[0])
	if !ok {
		return 0, false
	}
	lo, ok := hexNibble(hex[1])
	if !ok {
		return 0, false
	}
	return byte(hi<<4 | lo), true
}

// macHexDigits extracts the hexadecimal digits of a MAC address or OUI prefix
// in upper case. Only hexadecimal digits and the common MAC separators are
// accepted, and at least one OUI (six digits) is required.
func macHexDigits(value string) (string, bool) {
	var digits strings.Builder
	for _, r := range strings.TrimSpace(value) {
		switch {
		case r >= '0' && r <= '9':
			digits.WriteRune(r)
		case r >= 'a' && r <= 'f':
			digits.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'F':
			digits.WriteRune(r)
		case r == ':' || r == '-' || r == '.' || r == ' ' || r == '\t':
			continue
		default:
			return "", false
		}
	}
	hex := digits.String()
	if len(hex) < 6 {
		return "", false
	}
	return hex, true
}

// normalizeMAC extracts the hexadecimal digits of a MAC address and returns
// them in upper case. It returns an empty string when the input does not
// hold at least six octets.
func normalizeMAC(mac string) string {
	hex, ok := macHexDigits(mac)
	if !ok || len(hex) < 12 {
		return ""
	}
	return hex[:12]
}

// MACPrefix returns only the first three OUI octets of a MAC address (or an
// already shortened OUI prefix), in the form "DC:A6:32". The rest of the
// address is deliberately discarded so a public or audit record never carries
// a full device MAC.
func MACPrefix(mac string) string {
	hex, ok := macHexDigits(mac)
	if !ok {
		return ""
	}
	return hex[0:2] + ":" + hex[2:4] + ":" + hex[4:6]
}

// LookupVendor returns the curated vendor of a MAC address or OUI prefix.
// A locally administered (randomized) address never has a vendor, so it
// always returns an empty string and is never misattributed.
func LookupVendor(macOrPrefix string) string {
	if IsRandomizedMAC(macOrPrefix) {
		return ""
	}
	hex, ok := macHexDigits(macOrPrefix)
	if !ok {
		return ""
	}
	return ouiVendors[hex[:6]]
}

// VendorForMAC returns the curated vendor of a MAC address, or an empty
// string when the OUI prefix is not in the built-in table.
func VendorForMAC(mac string) string {
	return LookupVendor(mac)
}

// isBroadcastOrZeroMAC reports whether a MAC address is a broadcast,
// all-zero or multicast address that must never become a device hint.
func isBroadcastOrZeroMAC(mac string) bool {
	normalized := normalizeMAC(mac)
	if normalized == "" {
		return true
	}
	if normalized == "FFFFFFFFFFFF" || normalized == "000000000000" {
		return true
	}
	// The least significant bit of the first octet marks a group address.
	first, ok := hexNibble(normalized[0])
	if !ok {
		return true
	}
	second, ok := hexNibble(normalized[1])
	if !ok {
		return true
	}
	value := first<<4 | second
	return value&1 == 1
}

func hexNibble(ch byte) (int, bool) {
	switch {
	case ch >= '0' && ch <= '9':
		return int(ch - '0'), true
	case ch >= 'A' && ch <= 'F':
		return int(ch-'A') + 10, true
	case ch >= 'a' && ch <= 'f':
		return int(ch-'a') + 10, true
	default:
		return 0, false
	}
}
