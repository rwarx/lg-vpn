package importer

import "strings"

// Country detection is deliberately conservative: LG VPN only shows a country
// when the provider actually put it into the subscription name (flag emoji, ISO
// code or a known country name). Nothing is inferred from IP geolocation, so
// the UI never invents geography.

type countryInfo struct {
	Code    string
	Name    string
	Aliases []string
}

var countries = []countryInfo{
	{"NL", "Нидерланды", []string{"netherlands", "holland", "нидерланды", "голландия", "amsterdam", "амстердам"}},
	{"DE", "Германия", []string{"germany", "deutschland", "германия", "frankfurt", "франкфурт", "berlin", "берлин"}},
	{"US", "США", []string{"united states", "usa", "сша", "америка", "america", "new york", "нью-йорк", "los angeles", "dallas", "seattle", "miami"}},
	{"GB", "Великобритания", []string{"united kingdom", "great britain", "england", "britain", "великобритания", "англия", "london", "лондон"}},
	{"FR", "Франция", []string{"france", "франция", "paris", "париж"}},
	{"FI", "Финляндия", []string{"finland", "финляндия", "helsinki", "хельсинки"}},
	{"SE", "Швеция", []string{"sweden", "швеция", "stockholm", "стокгольм"}},
	{"NO", "Норвегия", []string{"norway", "норвегия", "oslo", "осло"}},
	{"DK", "Дания", []string{"denmark", "дания", "copenhagen"}},
	{"IS", "Исландия", []string{"iceland", "исландия"}},
	{"IE", "Ирландия", []string{"ireland", "ирландия", "dublin", "дублин"}},
	{"PL", "Польша", []string{"poland", "польша", "warsaw", "варшава"}},
	{"CZ", "Чехия", []string{"czech", "чехия", "praha", "прага"}},
	{"SK", "Словакия", []string{"slovakia", "словакия"}},
	{"HU", "Венгрия", []string{"hungary", "венгрия", "budapest", "будапешт"}},
	{"AT", "Австрия", []string{"austria", "австрия", "vienna", "вена"}},
	{"CH", "Швейцария", []string{"switzerland", "швейцария", "zurich", "цюрих"}},
	{"BE", "Бельгия", []string{"belgium", "бельгия"}},
	{"LU", "Люксембург", []string{"luxembourg", "люксембург"}},
	{"ES", "Испания", []string{"spain", "испания", "madrid", "мадрид"}},
	{"PT", "Португалия", []string{"portugal", "португалия", "lisbon", "лиссабон"}},
	{"IT", "Италия", []string{"italy", "италия", "milan", "милан", "rome", "рим"}},
	{"GR", "Греция", []string{"greece", "греция", "athens", "афины"}},
	{"CY", "Кипр", []string{"cyprus", "кипр"}},
	{"RO", "Румыния", []string{"romania", "румыния", "bucharest", "бухарест"}},
	{"BG", "Болгария", []string{"bulgaria", "болгария", "sofia", "софия"}},
	{"RS", "Сербия", []string{"serbia", "сербия", "belgrade", "белград"}},
	{"HR", "Хорватия", []string{"croatia", "хорватия"}},
	{"SI", "Словения", []string{"slovenia", "словения"}},
	{"MD", "Молдова", []string{"moldova", "молдова", "кишинёв", "chisinau"}},
	{"UA", "Украина", []string{"ukraine", "украина", "kyiv", "киев"}},
	{"LT", "Литва", []string{"lithuania", "литва", "vilnius", "вильнюс"}},
	{"LV", "Латвия", []string{"latvia", "латвия", "riga", "рига"}},
	{"EE", "Эстония", []string{"estonia", "эстония", "tallinn", "таллин"}},
	{"TR", "Турция", []string{"turkey", "turkiye", "турция", "istanbul", "стамбул"}},
	{"AE", "ОАЭ", []string{"united arab emirates", "emirates", "оаэ", "dubai", "дубай"}},
	{"IL", "Израиль", []string{"israel", "израиль", "tel aviv"}},
	{"AM", "Армения", []string{"armenia", "армения", "yerevan", "ереван"}},
	{"GE", "Грузия", []string{"georgia", "грузия", "tbilisi", "тбилиси"}},
	{"KZ", "Казахстан", []string{"kazakhstan", "казахстан", "almaty", "алматы"}},
	{"RU", "Россия", []string{"russia", "россия", "moscow", "москва", "saint petersburg"}},
	{"SG", "Сингапур", []string{"singapore", "сингапур"}},
	{"JP", "Япония", []string{"japan", "япония", "tokyo", "токио"}},
	{"KR", "Южная Корея", []string{"south korea", "korea", "корея", "seoul", "сеул"}},
	{"HK", "Гонконг", []string{"hong kong", "hongkong", "гонконг"}},
	{"TW", "Тайвань", []string{"taiwan", "тайвань"}},
	{"CN", "Китай", []string{"china", "китай", "shanghai", "шанхай"}},
	{"IN", "Индия", []string{"india", "индия", "mumbai", "мумбаи"}},
	{"TH", "Таиланд", []string{"thailand", "таиланд", "bangkok", "бангкок"}},
	{"VN", "Вьетнам", []string{"vietnam", "вьетнам"}},
	{"MY", "Малайзия", []string{"malaysia", "малайзия"}},
	{"ID", "Индонезия", []string{"indonesia", "индонезия", "jakarta", "джакарта"}},
	{"PH", "Филиппины", []string{"philippines", "филиппины"}},
	{"AU", "Австралия", []string{"australia", "австралия", "sydney", "сидней"}},
	{"NZ", "Новая Зеландия", []string{"new zealand", "новая зеландия"}},
	{"CA", "Канада", []string{"canada", "канада", "toronto", "торонто", "montreal", "монреаль"}},
	{"MX", "Мексика", []string{"mexico", "мексика"}},
	{"BR", "Бразилия", []string{"brazil", "бразилия", "sao paulo"}},
	{"AR", "Аргентина", []string{"argentina", "аргентина"}},
	{"CL", "Чили", []string{"chile", "чили"}},
	{"ZA", "ЮАР", []string{"south africa", "юар", "южная африка"}},
	{"NG", "Нигерия", []string{"nigeria", "нигерия"}},
	{"EG", "Египет", []string{"egypt", "египет"}},
	{"SA", "Саудовская Аравия", []string{"saudi", "саудовская"}},
}

var byCode = func() map[string]countryInfo {
	m := make(map[string]countryInfo, len(countries))
	for _, c := range countries {
		m[c.Code] = c
	}
	return m
}()

// DetectCountry returns the ISO code and Russian country name when the node
// name explicitly contains a flag, ISO code or known country/city name.
func DetectCountry(name string) (string, string) {
	if name == "" {
		return "", ""
	}
	if code := flagCode(name); code != "" {
		if c, ok := byCode[code]; ok {
			return c.Code, c.Name
		}
		return code, ""
	}
	lower := strings.ToLower(name)

	best := -1
	var found countryInfo
	for _, c := range countries {
		for _, a := range c.Aliases {
			if i := strings.Index(lower, a); i >= 0 && (best < 0 || i < best) {
				best = i
				found = c
			}
		}
	}
	if best >= 0 {
		return found.Code, found.Name
	}

	// ISO code as a standalone first token, e.g. "NL-1", "DE Amsterdam", "US | East".
	for _, tok := range strings.FieldsFunc(name, func(r rune) bool {
		return !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z'))
	}) {
		if len(tok) != 2 {
			continue
		}
		code := strings.ToUpper(tok)
		if c, ok := byCode[code]; ok {
			return c.Code, c.Name
		}
		break
	}
	return "", ""
}

func flagCode(name string) string {
	runes := []rune(name)
	for i := 0; i+1 < len(runes); i++ {
		a, b := runes[i], runes[i+1]
		if a >= 0x1F1E6 && a <= 0x1F1FF && b >= 0x1F1E6 && b <= 0x1F1FF {
			return string([]rune{'A' + (a - 0x1F1E6), 'A' + (b - 0x1F1E6)})
		}
	}
	return ""
}
