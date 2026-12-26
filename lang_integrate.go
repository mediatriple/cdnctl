package main

// Translations of the texts written when the three command families were put
// together: the places where a family's command meets the API routes of this
// round. One entry per text: the English text exactly as the code gives it to
// the translate function, then Turkish, Spanish, French, Russian, Arabic and
// Persian.

type integrateMessage struct {
	en, tr, es, fr, ru, ar, fa string
}

func init() {
	byLang := map[string]map[string]string{
		langTR: {}, langES: {}, langFR: {}, langRU: {}, langAR: {}, langFA: {},
	}
	for _, m := range integrateMessages {
		byLang[langTR][m.en] = m.tr
		byLang[langES][m.en] = m.es
		byLang[langFR][m.en] = m.fr
		byLang[langRU][m.en] = m.ru
		byLang[langAR][m.en] = m.ar
		byLang[langFA][m.en] = m.fa
	}
	for lang, messages := range byLang {
		addMessages(lang, messages)
	}
}

var integrateMessages = []integrateMessage{
	{
		en: "The rule's secrets are not in this output: %s reads \"(set)\". Leave it as it is and update keeps what is stored; write a new value to replace it.",
		tr: "Kuralın gizli değerleri bu çıktıda yok: %s alanında \"(set)\" yazıyor. Olduğu gibi bırakırsanız update kayıtlı değeri korur; değiştirmek için yeni değeri yazın.",
		es: "Los secretos de la regla no están en esta salida: %s dice \"(set)\". Déjelo como está y update conserva lo guardado; escriba un valor nuevo para reemplazarlo.",
		fr: "Les secrets de la règle ne figurent pas dans cette sortie : %s contient \"(set)\". Laissez-le tel quel et update conserve la valeur enregistrée ; écrivez une nouvelle valeur pour la remplacer.",
		ru: "Секретов правила в этом выводе нет: в %s стоит \"(set)\". Оставьте как есть, и update сохранит записанное значение; чтобы заменить его, впишите новое.",
		ar: "القيم السرية للقاعدة ليست في هذا الناتج: %s يحتوي على \"(set)\". اتركه كما هو ليحتفظ update بالقيمة المخزّنة، أو اكتب قيمة جديدة لاستبدالها.",
		fa: "مقدارهای محرمانهٔ قاعده در این خروجی نیستند: در %s نوشته شده \"(set)\". اگر همان‌طور بماند update مقدار ذخیره‌شده را نگه می‌دارد؛ برای جایگزینی، مقدار تازه را بنویسید.",
	},
	{
		en: "This rule is a redirect: change it with `cdnctl cdn redirects update`.",
		tr: "Bu kural bir yönlendirme: `cdnctl cdn redirects update` ile değiştirin.",
		es: "Esta regla es una redirección: cámbiela con `cdnctl cdn redirects update`.",
		fr: "Cette règle est une redirection : modifiez-la avec `cdnctl cdn redirects update`.",
		ru: "Это правило — перенаправление: измените его командой `cdnctl cdn redirects update`.",
		ar: "هذه القاعدة إعادة توجيه: غيّرها بالأمر `cdnctl cdn redirects update`.",
		fa: "این قاعده یک تغییر مسیر است: آن را با `cdnctl cdn redirects update` تغییر دهید.",
	},
	{
		en: "%s holds \"(set)\" in %s: that stands for a secret of the rule the file was read from, and a new rule has none. Write the secret itself there, or remove the entry, and run the command again.",
		tr: "%s dosyasında %s alanında \"(set)\" yazıyor: bu, dosyanın alındığı kuralın gizli değerinin yerini tutar; yeni bir kuralda böyle bir değer yoktur. Oraya gizli değerin kendisini yazın ya da alanı kaldırın, sonra komutu yeniden çalıştırın.",
		es: "%s contiene \"(set)\" en %s: eso representa un secreto de la regla de la que se leyó el archivo, y una regla nueva no tiene ninguno. Escriba ahí el secreto mismo, o quite la entrada, y ejecute el comando de nuevo.",
		fr: "%s contient \"(set)\" dans %s : cela tient lieu d'un secret de la règle dont le fichier a été lu, et une nouvelle règle n'en a pas. Écrivez-y le secret lui-même, ou supprimez l'entrée, puis relancez la commande.",
		ru: "В файле %s в поле %s стоит \"(set)\": это место секрета того правила, из которого получен файл, а у нового правила его нет. Впишите туда сам секрет или удалите поле и запустите команду снова.",
		ar: "الملف %s يحتوي على \"(set)\" في %s: هذه العلامة تقوم مقام قيمة سرية للقاعدة التي قُرئ منها الملف، والقاعدة الجديدة ليس لها قيمة مخزّنة. اكتب القيمة السرية نفسها هناك، أو احذف الحقل، ثم شغّل الأمر من جديد.",
		fa: "در پروندهٔ %s در %s نوشته شده \"(set)\": این نشانه به‌جای مقدار محرمانهٔ قاعده‌ای است که پرونده از آن خوانده شده، و قاعدهٔ تازه چنین مقداری ندارد. خودِ مقدار محرمانه را آنجا بنویسید یا آن ورودی را بردارید و فرمان را دوباره اجرا کنید.",
	},
}
