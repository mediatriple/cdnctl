package main

// Translations of the texts in registry.go. A command family keeps its own
// texts the same way: one init() in a file named lang_<family>.go that calls
// addMessages once per language.
func init() {
	const needsSession = "This command needs a login session. The saved token is a limited one (deploy or certificate only) and cannot run it. Sign in first: cdnctl login"
	const featureIsOff = "This feature is not available on this installation."

	addMessages(langTR, map[string]string{
		needsSession: "Bu komut için oturum açmış olmanız gerekir. Kayıtlı token sınırlı bir token (yalnızca deploy ya da sertifika için) ve bu komutu çalıştıramaz. Önce oturum açın: cdnctl login",
		featureIsOff: "Bu özellik bu kurulumda kullanılamıyor.",
	})
	addMessages(langES, map[string]string{
		needsSession: "Este comando necesita una sesión iniciada. El token guardado es limitado (solo para despliegues o certificados) y no puede ejecutarlo. Inicie sesión primero: cdnctl login",
		featureIsOff: "Esta función no está disponible en esta instalación.",
	})
	addMessages(langFR, map[string]string{
		needsSession: "Cette commande nécessite une session ouverte. Le jeton enregistré est limité (déploiement ou certificat uniquement) et ne peut pas l'exécuter. Connectez-vous d'abord : cdnctl login",
		featureIsOff: "Cette fonctionnalité n'est pas disponible sur cette installation.",
	})
	addMessages(langRU, map[string]string{
		needsSession: "Для этой команды нужен вход в учётную запись. Сохранённый токен ограничен (только деплой или сертификаты) и не может её выполнить. Сначала войдите: cdnctl login",
		featureIsOff: "Эта функция недоступна в этой установке.",
	})
	addMessages(langAR, map[string]string{
		needsSession: "يتطلب هذا الأمر تسجيل الدخول. الرمز المحفوظ محدود (للنشر أو للشهادات فقط) ولا يمكنه تنفيذ هذا الأمر. سجّل الدخول أولاً: cdnctl login",
		featureIsOff: "هذه الميزة غير متاحة في هذا التثبيت.",
	})
	addMessages(langFA, map[string]string{
		needsSession: "این فرمان به ورود به حساب نیاز دارد. توکن ذخیره‌شده محدود است (فقط برای استقرار یا گواهی) و نمی‌تواند این فرمان را اجرا کند. ابتدا وارد شوید: cdnctl login",
		featureIsOff: "این قابلیت در این نصب در دسترس نیست.",
	})
}
