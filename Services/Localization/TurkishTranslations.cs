using System.Collections.Generic;

namespace WhyCantIDelete.Services.Localization;

/// <summary>
/// Turkish user-interface text. The English source text is the key, so a missing entry simply
/// shows English. Add another language by adding a class like this one and selecting it in
/// <see cref="Loc"/>; the rest of the application does not change.
/// </summary>
internal static class TurkishTranslations
{
    public static readonly Dictionary<string, string> Map = new(StringComparer.Ordinal)
    {
        // ---------------------------------------------------------------- shell and navigation
        ["Back"] = "Geri",
        ["Close"] = "Kapat",
        ["Minimize"] = "Simge durumuna küçült",
        ["Dismiss"] = "Kapat",
        ["Settings"] = "Ayarlar",
        ["Updates"] = "Güncellemeler",
        ["Lock Results"] = "Kilit Sonuçları",
        ["Inspector"] = "İnceleyici",
        ["Drop to inspect locks"] = "Kilitleri incelemek için bırakın",
        ["File or folder"] = "Dosya veya klasör",
        ["Standard user mode: some actions are limited. Restart as administrator for full access."] =
            "Standart kullanıcı modunda bazı işlemler kısıtlı çalışabilir. Tam erişim için yönetici olarak yeniden başlatın.",
        ["Administrator status. Click to elevate."] =
            "Yönetici durumu. Yükseltmek için tıklayın.",
        ["Administrator rights are active."] = "Yönetici hakları etkin.",
        ["Current CoreFixKit version (update channel)"] = "Geçerli CoreFixKit sürümü (güncelleme kanalı)",

        // ---------------------------------------------------------------- settings
        ["Elevate"] = "Yükselt",
        ["ELEVATED"] = "YÖNETİCİ",
        ["BEHAVIOR & SAFETY"] = "DAVRANIŞ VE GÜVENLİK",
        ["Send Deleted Files to Recycle Bin"] = "Silinen dosyaları Geri Dönüşüm Kutusu'na gönder",
        ["When off, deletions are permanent and cannot be undone."] =
            "Kapalıyken silme işlemleri kalıcıdır ve geri alınamaz.",
        ["Confirm Before Killing Processes"] = "Süreçleri sonlandırmadan önce onay iste",
        ["Shows a confirmation dialog before terminating a lock owner."] =
            "Kilit sahibi sonlandırılmadan önce bir onay penceresi gösterir.",
        ["Windows Explorer Context Menu"] = "Windows Gezgini sağ tık menüsü",
        ["Adds 'Inspect with CoreFixKit' to file and folder right-click menus (current user)."] =
            "Dosya ve klasör sağ tık menülerine 'CoreFixKit ile incele' ekler (yalnızca geçerli kullanıcı).",
        ["LANGUAGE"] = "DİL",
        ["App Lang"] = "Uygulama dili",
        ["Language"] = "Dil",
        ["Follows the Windows display language on first start. A change applies when CoreFixKit restarts."] =
            "İlk başlatmada Windows görüntüleme dilini izler. Değişiklik, CoreFixKit yeniden başlatılınca uygulanır.",
        ["Follows the Windows display language on first start."] =
            "İlk başlatmada Windows görüntüleme dilini izler.",
        ["Restart CoreFixKit to apply the new language."] =
            "Dil değişikliğinin uygulanması için programın yeniden başlatılması gerekiyor.",
        ["Restart"] = "Yeniden başlat",
        ["Restart failed: "] = "Yeniden başlatma başarısız: ",
        ["CRASH SENTINEL"] = "ÇÖKME GÖZCÜSÜ",
        ["Watch for Crashes"] = "Çökmeleri izle",
        ["Records new Windows Error Reporting crashes in the crash diary and shows a tray notification."] =
            "Yeni Windows Hata Raporlama çökmelerini çökme günlüğüne kaydeder ve sistem tepsisinde bildirim gösterir.",
        ["Keep Running in the Tray"] = "Sistem tepsisinde çalışmaya devam et",
        ["Closing the window hides it to the notification area instead of exiting."] =
            "Pencere kapatıldığında uygulama kapanmaz, sistem tepsisine küçülür.",
        ["Start with Windows"] = "Başlangıçta başlat",
        ["Starts minimised in the tray after sign-in (current user only)."] =
            "Oturum açıldığında küçültülmüş olarak sistem tepsisinde başlar (yalnızca geçerli kullanıcı).",
        ["SUPPORT & RECOVERY"] = "RAPOR VE KURTARMA",
        ["Create a Support Bundle"] = "Rapor oluştur",
        ["One .zip with host and runtime facts, crash codes, event times and action categories. Personal identities and private paths are removed."] =
            "Sistem ve çalışma zamanı bilgilerini, çökme kodlarını, olay zamanlarını ve işlem türlerini tek bir .zip dosyasında toplar. Kişisel kimlikler ve özel yollar kaldırılır.",
        ["Create bundle..."] = "Rapor oluştur...",
        ["ACTION JOURNAL"] = "İŞLEM GÜNLÜĞÜ",
        ["No action yet. Deletes, quarantines, service stops and handle closes appear here with a one-click undo where the action is truly reversible."] =
            "Henüz işlem yok. Silme, karantina, hizmet durdurma ve tanıtıcı kapatma işlemleri, gerçekten geri alınabilir olduklarında tek tıkla geri alma bağlantısıyla burada görünür.",
        ["No action has been performed yet."] = "Henüz işlem yapılmadı.",
        ["{0} action(s) recorded  ·  {1} reversible now  ·  {2} reversed"] =
            "{0} işlem kaydedildi  ·  {1} şimdi geri alınabilir  ·  {2} geri alındı",
        ["Undo"] = "Geri al",

        // ---------------------------------------------------------------- DeleteFix
        ["View Locks"] = "Kilitleri gör",
        ["Delete Now"] = "Şimdi sil",
        ["Delete Permanently (Shift+Del)"] = "Kalıcı olarak sil (Shift+Del)",
        ["Drop a file or folder here"] = "Bir dosya veya klasörü buraya bırakın",
        ["or choose a target below to inspect locks"] = "veya kilitleri görmek için aşağıdan bir hedef seçin",
        ["Ready. Choose a file or folder to inspect."] = "Hazır. İncelemek için bir dosya veya klasör seçin.",
        ["Select File"] = "Dosya seç",
        ["Select Folder"] = "Klasör seç",
        ["Select a file to inspect"] = "İncelenecek dosyayı seçin",
        ["Select a folder to inspect"] = "İncelenecek klasörü seçin",
        ["Select a target to begin"] = "Başlamak için bir hedef seçin",
        ["Select a file to inspect or drop one here"] = "İncelenecek bir dosya seçin veya buraya bırakın",
        ["Re-scan this target"] = "Bu hedefi yeniden tara",
        ["Open File Location"] = "Dosya konumunu aç",
        ["Open folder"] = "Klasörü aç",
        ["Move / Rename"] = "Taşı / Yeniden adlandır",
        ["Quarantine"] = "Karantinaya al",
        ["Quarantine file"] = "Dosyayı karantinaya al",
        ["Stop Service"] = "Hizmeti durdur",
        ["Clear"] = "Temizle",
        ["Remove"] = "Kaldır",
        ["Copy executable path"] = "Yürütülebilir dosya yolunu kopyala",
        ["Restart as Administrator"] = "Yönetici olarak yeniden başlat",
        ["Restart as Admin"] = "Yönetici olarak başlat",
        ["Administrator required"] = "Yönetici gerekli",
        ["Administrator privileges required"] = "Yönetici hakları gerekli",
        ["Administrator"] = "Yönetici",
        ["Standard User"] = "Standart kullanıcı",
        ["Standard user. Click to restart with Administrator rights."] =
            "Standart kullanıcı. Yönetici haklarıyla yeniden başlatmak için tıklayın.",
        ["Restart to unlock protected processes and services."] =
            "Korumalı süreçlerin ve hizmetlerin kilidini açmak için yeniden başlatın.",
        ["Restart CoreFixKit as Administrator to continue with the current target."] =
            "Geçerli hedefle devam etmek için CoreFixKit'i yönetici olarak yeniden başlatın.",
        ["CoreFixKit will restart with Administrator rights and keep the current target in CoreFixLib."] =
            "CoreFixKit yönetici haklarıyla yeniden başlayacak ve geçerli hedefi CoreFixLib içinde koruyacak.",
        ["Running as administrator"] = "Yönetici olarak çalışıyor.",
        ["Running as standard user"] = "Standart kullanıcı olarak çalışıyor.",
        ["Protected processes, services and reboot deletion are available."] =
            "Korumalı süreçler, hizmetler ve yeniden başlatmada silme kullanılabilir.",
        ["Running with"] = "Çalışıyor:",
        ["Target:"] = "Hedef:",
        ["Offset: "] = "Konum: ",
        ["Scanning..."] = "Taranıyor...",
        ["Scanning for locks..."] = "Kilitler taranıyor...",
        ["Starting lock analysis..."] = "Kilit analizi başlatılıyor...",
        ["Closing captured file handles..."] = "Yakalanan dosya tanıtıcıları kapatılıyor...",
        ["Deleting the target..."] = "Hedef siliniyor...",
        ["Deleting the target permanently..."] = "Hedef kalıcı olarak siliniyor...",
        ["Moving the target..."] = "Hedef taşınıyor...",
        ["Protected Windows OS paths cannot be moved."] =
            "Korumalı Windows işletim sistemi yolları taşınamaz.",
        ["Rename / Move"] = "Yeniden adlandır / Taşı",
        ["Move/rename failed: "] = "Taşıma/yeniden adlandırma başarısız: ",
        ["Deleting target after process-tree termination..."] =
            "Süreç ağacı sonlandırıldıktan sonra hedef siliniyor...",
        ["Scheduling deletion on the next reboot..."] = "Silme işlemi sonraki yeniden başlatmaya planlanıyor...",
        ["Suspending and terminating process tree(s)..."] = "Süreç ağacı (ağaçları) askıya alınıp sonlandırılıyor...",
        ["Suspending and terminating process tree..."] = "Süreç ağacı askıya alınıp sonlandırılıyor...",
        ["Suspending and terminating locking process tree(s)..."] =
            "Kilidi tutan süreç ağacı (ağaçları) askıya alınıp sonlandırılıyor...",
        ["Open in another program / sharing violation detected. Re-scanning locks..."] =
            "Başka bir programda açık / paylaşım ihlali algılandı. Kilitler yeniden taranıyor...",
        ["Sharing violation detected. Running deep lock scan..."] =
            "Paylaşım ihlali algılandı. Derin kilit taraması yapılıyor...",
        ["Sharing violation detected without a named owner."] =
            "Paylaşım ihlali algılandı, sahibi belirlenemedi.",
        ["Sharing violation persists with no visible owner. Try Schedule Reboot Delete."] =
            "Paylaşım ihlali sürüyor ve sahibi görünmüyor. Yeniden başlatmada silmeyi deneyin.",
        ["Open in another program: no visible lock owner. Kill Process Tree & Delete or Schedule Reboot Delete may be required."] =
            "Başka bir programda açık: görünür kilit sahibi yok. 'Süreç Ağacını Sonlandır ve Sil' veya 'Yeniden Başlatmada Sil' gerekebilir.",
        ["Exclusive access was denied by a sharing violation; no owner was verified."] =
            "Özel erişim bir paylaşım ihlali nedeniyle reddedildi; sahibi doğrulanamadı.",
        ["A lock exists, but its owner is hidden"] = "Bir kilit var, ancak sahibi gizli",
        ["No locks found — the target appears free."] = "Kilit bulunamadı — hedef serbest görünüyor.",
        ["No active locks found"] = "Etkin kilit bulunamadı",
        ["No closable file handle"] = "Kapatılabilir dosya tanıtıcısı yok",
        ["No NT file handle was captured for this process."] =
            "Bu süreç için NT dosya tanıtıcısı yakalanamadı.",
        ["This target appears free. You can delete it now."] =
            "Bu hedef serbest görünüyor. Şimdi silebilirsiniz.",
        ["Locks detected. Use 'Kill Process Tree & Delete' to release and remove the target."] =
            "Kilitler algılandı. Kilidi açıp hedefi silmek için 'Süreç Ağacını Sonlandır ve Sil' kullanın.",
        ["Only a Loaded Module (DLL/EXE) lock was detected. Memory-mapped modules require process-tree termination."] =
            "Yalnızca yüklenmiş modül (DLL/EXE) kilidi algılandı. Belleğe eşlenen modüller süreç ağacının sonlandırılmasını gerektirir.",
        ["Only a Working Directory (CWD) lock was detected. Use Kill Process Tree & Delete."] =
            "Yalnızca çalışma dizini (CWD) kilidi algılandı. 'Süreç Ağacını Sonlandır ve Sil' kullanın.",
        ["Handle close did not fully release the lock. Escalating to Kill Process Tree & Delete."] =
            "Tanıtıcı kapatma kilidi tamamen çözmedi. 'Süreç Ağacını Sonlandır ve Sil' adımına geçiliyor.",
        ["Still locked after process-tree termination"] = "Süreç ağacı sonlandırıldıktan sonra hâlâ kilitli",
        ["Lock status is indeterminate"] = "Kilit durumu belirsiz",
        ["Protected lock owners detected"] = "Korumalı kilit sahipleri algılandı",
        ["All locking processes are protected (Critical Windows OS / Kernel Anti-Cheat). Kill Process Tree is disabled."] =
            "Kilidi tutan tüm süreçler korumalı (kritik Windows bileşeni / çekirdek düzeyi hile önleme). Süreç ağacını sonlandırma devre dışı.",
        ["No safe, non-protected process could be terminated. Consider Schedule Reboot Delete."] =
            "Güvenli ve korumasız hiçbir süreç sonlandırılamadı. Yeniden başlatmada silmeyi düşünün.",
        ["No terminable process available"] = "Sonlandırılabilir süreç yok",
        ["Protected Windows OS path cannot be deleted or scheduled for boot deletion"] =
            "Korumalı Windows işletim sistemi yolu silinemez veya önyüklemede silinmek üzere planlanamaz",
        ["No single stoppable service is attributed to this process."] =
            "Bu süreçle ilişkilendirilmiş, durdurulabilir tek bir hizmet yok.",
        ["Terminating a protected critical process is blocked."] =
            "Korumalı kritik bir süreci sonlandırma engellendi.",
        ["Actions on a protected critical process are blocked."] =
            "Korumalı kritik bir süreç üzerinde işlemler engellendi.",
        ["Service actions on a kernel / anti-cheat protected process are blocked."] =
            "Çekirdek düzeyi hile önleme korumalı bir süreçte hizmet işlemleri engellendi.",
        ["Administrator privileges are required to terminate this elevated/system-session process"] =
            "Bu yükseltilmiş/sistem oturumundaki süreci sonlandırmak için yönetici hakları gerekir",
        ["watchdog/child processes will be included"] = "bekçi/alt süreçler dahil edilecek",
        ["Watchdog/child processes will be included (except protected shells/system processes). Unsaved work may be lost."] =
            "Bekçi/alt süreçler dahil edilir (korumalı kabuk ve sistem süreçleri hariç). Kaydedilmemiş çalışma kaybolabilir.",
        ["The full process tree(s) for locking processes will be suspended and terminated before deletion. "] =
            "Kilidi tutan süreçlerin tüm süreç ağaçları silmeden önce askıya alınıp sonlandırılacak. ",
        ["Kill Process Tree & Delete"] = "Süreç Ağacını Sonlandır ve Sil",
        ["Kill process tree and delete"] = "Süreç ağacını sonlandır ve sil",
        ["Kill process tree(s) and delete"] = "Süreç ağaçlarını sonlandır ve sil",
        ["Unlock & Delete"] = "Kilidi aç ve sil",
        ["Unlock handle(s) and delete"] = "Tanıtıcı(ları) kapat ve sil",
        ["Unlock"] = "Kilidi aç",
        ["Delete target"] = "Hedefi sil",
        ["Permanently delete target"] = "Hedefi kalıcı olarak sil",
        ["Delete permanently"] = "Kalıcı olarak sil",
        ["Move to Recycle Bin"] = "Geri Dönüşüm Kutusu'na taşı",
        ["Schedule Reboot Delete"] = "Yeniden başlatmada silmeyi planla",
        ["Schedule deletion on next reboot"] = "Sonraki yeniden başlatmada silmeyi planla",
        ["Send to Recycle Bin is off, so the target will be deleted permanently."] =
            "Geri Dönüşüm Kutusu kapalı, bu nedenle hedef kalıcı olarak silinecek.",
        ["The target will be moved to the Recycle Bin."] = "Hedef Geri Dönüşüm Kutusu'na taşınacak.",
        ["The target will be deleted permanently. This cannot be undone."] =
            "Hedef kalıcı olarak silinecek. Bu işlem geri alınamaz.",
        ["Final warning before scheduling boot-time deletion"] =
            "Önyükleme sırasında silmeyi planlamadan önce son uyarı",
        ["HIGH-SEVERITY WARNING: Reboot Delete"] = "YÜKSEK RİSK UYARISI: Yeniden başlatmada silme",
        ["I Understand the Risk — Schedule Reboot Delete"] = "Riski anlıyorum — yeniden başlatmada silmeyi planla",
        ["Windows will attempt to erase this path during early boot, before most applications and services start."] =
            "Windows bu yolu, çoğu uygulama ve hizmet başlamadan önce önyüklemenin başında silmeye çalışır.",
        ["Only continue if you understand the risk and have verified the target is a valid non-OS user/app path."] =
            "Yalnızca riski anlıyorsanız ve hedefin işletim sistemine ait olmayan geçerli bir kullanıcı/uygulama yolu olduğunu doğruladıysanız devam edin.",
        ["Schedule Reboot Delete is available for this non-OS path."] =
            "Bu işletim sistemi dışı yol için yeniden başlatmada silme kullanılabilir.",
        ["Termination, suspension, and handle-close actions are blocked for protected components. Use Schedule Reboot Delete only for valid non-OS paths."] =
            "Korumalı bileşenler için sonlandırma, askıya alma ve tanıtıcı kapatma işlemleri engellidir. Yeniden başlatmada silmeyi yalnızca geçerli, işletim sistemi dışı yollar için kullanın.",
        ["Stop Windows service"] = "Windows hizmetini durdur",
        ["Stop Windows service before process-tree termination"] =
            "Süreç ağacı sonlandırılmadan önce Windows hizmetini durdur",
        ["Stop service"] = "Hizmeti durdur",
        ["Stop service & continue"] = "Hizmeti durdur ve devam et",
        ["Open in another program"] = "Başka bir programda açık",
        ["Target deleted"] = "Hedef silindi",
        ["Yes, Continue"] = "Evet, devam et",
        ["Yes, Continue (15s)"] = "Evet, devam et (15 sn)",
        ["Cancel"] = "İptal",
        ["Confirm"] = "Onayla",
        ["Confirm action"] = "İşlemi onayla",
        ["Confirm before deleting"] = "Silmeden önce onayla",
        ["Continue"] = "Devam et",
        ["Scan cancelled."] = "Tarama iptal edildi.",
        ["Scan cancelled"] = "Tarama iptal edildi",
        ["Scan failed"] = "Tarama başarısız",
        ["Scan failed: "] = "Tarama başarısız: ",
        ["Delete failed: "] = "Silme başarısız: ",
        ["Action failed: "] = "İşlem başarısız: ",
        ["Export failed: "] = "Dışa aktarma başarısız: ",
        ["Invalid target"] = "Geçersiz hedef",
        ["Invalid path: "] = "Geçersiz yol: ",
        ["The path does not exist: "] = "Yol bulunamadı: ",
        ["The selected path does not exist."] = "Seçilen yol bulunamadı.",
        ["The target no longer exists."] = "Hedef artık mevcut değil.",
        ["The target was removed during escalation."] = "Hedef yükseltme sırasında kaldırıldı.",
        ["Choose an existing file or folder first."] = "Önce mevcut bir dosya veya klasör seçin.",
        ["Choose a process to inspect, or use the primary action below."] =
            "İncelemek için bir süreç seçin veya aşağıdaki ana işlemi kullanın.",
        ["Drop a file or folder to try again."] = "Yeniden denemek için bir dosya veya klasör bırakın.",
        ["Drop another file or folder to inspect its locks."] =
            "Kilitlerini incelemek için başka bir dosya veya klasör bırakın.",
        ["Multiple clipboard items found; inspecting the first one."] =
            "Panoda birden çok öğe var; ilki inceleniyor.",
        ["Multiple items were dropped; inspecting the first one."] =
            "Birden çok öğe bırakıldı; ilki inceleniyor.",
        ["Clipboard does not contain a valid file or folder path."] =
            "Pano geçerli bir dosya veya klasör yolu içermiyor.",
        ["This action needs elevated privileges."] = "Bu işlem yükseltilmiş yetki gerektirir.",
        ["This action requires elevation (UAC). Restart CoreFixKit as Administrator to continue."] =
            "Bu işlem yükseltme (UAC) gerektirir. Devam etmek için CoreFixKit'i yönetici olarak yeniden başlatın.",
        ["Administrator elevation was cancelled."] = "Yönetici yükseltmesi iptal edildi.",
        ["Restart as Administrator was cancelled or failed."] =
            "Yönetici olarak yeniden başlatma iptal edildi veya başarısız oldu.",
        ["Already running with Administrator rights."] = "Zaten yönetici haklarıyla çalışıyor.",
        ["Preference changed for this session, but could not be saved: "] =
            "Tercih bu oturum için değiştirildi, ancak kaydedilemedi: ",
        ["Quarantine file?"] = "Dosya karantinaya alınsın mı?",
        ["Quarantine was cancelled."] = "Karantina iptal edildi.",
        ["The file will be moved into the .corefix_quarantine folder. You can restore it later if needed."] =
            "Dosya .corefix_quarantine klasörüne taşınacak. Gerekirse daha sonra geri yükleyebilirsiniz.",
        ["Restore Backup"] = "Yedeği geri yükle",
        ["Move this file out of the application folder to isolate it."] =
            "Dosyayı yalıtmak için uygulama klasörünün dışına taşıyın.",
        ["Rename or move"] = "Yeniden adlandır veya taşı",
        ["Rename or move the target"] = "Hedefi yeniden adlandır veya taşı",
        ["Rename or move file"] = "Dosyayı yeniden adlandır veya taşı",
        ["Rename or move folder"] = "Klasörü yeniden adlandır veya taşı",
        ["Source"] = "Kaynak",
        ["New path or name"] = "Yeni yol veya ad",
        ["Browse..."] = "Gözat...",
        ["Select the destination folder"] = "Hedef klasörü seçin",
        ["Enter a new name or a full destination path."] = "Yeni bir ad veya tam hedef yolu girin.",
        ["The destination already exists. Choose another name."] =
            "Hedef zaten mevcut. Başka bir ad seçin.",
        ["The destination folder does not exist."] = "Hedef klasör mevcut değil.",
        ["A folder cannot be moved inside itself."] = "Bir klasör kendi içine taşınamaz.",
        ["FILE HANDLE"] = "DOSYA TANITICISI",
        ["NT HANDLES"] = "NT TANITICILARI",
        ["NT handles"] = "NT tanıtıcıları",
        ["LOCK EVIDENCE"] = "KİLİT KANITI",
        ["LOCKED RESOURCE"] = "KİLİTLİ KAYNAK",
        ["DETECTION METHOD"] = "ALGILAMA YÖNTEMİ",
        ["WINDOWS SERVICE ATTRIBUTION"] = "WINDOWS HİZMETİ ATFI",
        ["WORKING DIR (CWD)"] = "ÇALIŞMA DİZİNİ (CWD)",
        ["DLL / MODULE"] = "DLL / MODÜL",
        ["WHY IT LOCKS"] = "NEDEN KİLİTLİ",
        ["PROCESS ARCH"] = "SÜREÇ MİMARİSİ",
        ["CRITICAL OS"] = "KRİTİK İŞLETİM SİSTEMİ",
        ["SYSTEM MODULE"] = "SİSTEM MODÜLÜ",
        ["IDENTITY UNVERIFIED"] = "KİMLİK DOĞRULANMADI",
        ["WATCHING"] = "İZLENİYOR",
        ["READ-ONLY"] = "SALT OKUNUR",
        ["LOCKED"] = "KİLİTLİ",
        ["PROTECTED"] = "KORUMALI",
        ["VALIDATED"] = "DOĞRULANDI",
        ["CORRUPT"] = "BOZUK",
        ["INVALID IMAGE"] = "GEÇERSİZ GÖRÜNTÜ",
        ["ARCH MISMATCH"] = "MİMARİ UYUŞMAZLIĞI",
        ["unknown"] = "bilinmiyor",
        ["Unknown file"] = "Bilinmeyen dosya",
        ["in use"] = "kullanımda",
        ["sharing"] = "paylaşım",
        ["no change"] = "değişiklik yok",
        ["Watched targets are unchanged."] = "İzlenen hedefler değişmedi.",
        ["Watchlist could not be read"] = "İzleme listesi okunamadı",
        ["Watchlist check failed: "] = "İzleme listesi denetimi başarısız: ",
        ["Watchlist: "] = "İzleme listesi: ",
        ["Watch this target"] = "Bu hedefi izle",
        ["Watchdog/child processes"] = "Bekçi/alt süreçler",
        ["Explorer holds a direct lock on this path. Close the matching Explorer/preview window manually (explorer.exe will not be terminated)."] =
            "Windows Gezgini bu yol üzerinde doğrudan kilit tutuyor. İlgili Windows Gezgini/önizleme penceresini elle kapatın (explorer.exe sonlandırılmaz).",
        ["explorer.exe holds a direct lock on this path. Close the matching Explorer/preview window manually (explorer.exe will not be terminated)."] =
            "explorer.exe bu yol üzerinde doğrudan kilit tutuyor. İlgili Windows Gezgini/önizleme penceresini elle kapatın (explorer.exe sonlandırılmaz).",
        ["A kernel/protected process may be hiding its handle. Use 'Kill Process Tree & Delete' or schedule a reboot delete."] =
            "Çekirdek düzeyi/korumalı bir süreç tanıtıcısını gizliyor olabilir. 'Süreç Ağacını Sonlandır ve Sil' kullanın veya yeniden başlatmada silmeyi planlayın.",

        // ---------------------------------------------------------------- CoreFixLib
        ["CORE DLL & RUNTIME DOCTOR"] = "ÇEKİRDEK DLL VE ÇALIŞMA ZAMANI DOKTORU",
        ["Native PE headers, imports, architecture and runtime inventory — no filename guessing."] =
            "Yerel PE başlıkları, içe aktarımlar, mimari ve çalışma zamanı envanteri — dosya adına dayalı tahmin yok.",
        ["PE32/PE32+ Native Inspector · Installed runtimes"] =
            "PE32/PE32+ Yerel İnceleyici · Kurulu çalışma zamanları",
        ["Drop an .exe or application folder"] = ".exe veya uygulama klasörü bırakın",
        ["Drop an .exe, .dll or folder here"] = ".exe, .dll veya klasörü buraya bırakın",
        ["Drop .exe to diagnose or file to unlock"] =
            "Tanılamak için .exe, kilidi açmak için dosya bırakın",
        ["Select .exe"] = ".exe seç",
        ["Select an executable to diagnose"] = "Tanılanacak yürütülebilir dosyayı seçin",
        ["Select an executable first."] = "Önce bir yürütülebilir dosya seçin.",
        ["Run a binary audit first."] = "Önce bir ikili dosya denetimi çalıştırın.",
        ["Export Report..."] = "Raporu dışa aktar...",
        ["Export CoreFixLib Diagnostic Report"] = "CoreFixLib tanılama raporunu dışa aktar",
        ["Copy Report"] = "Raporu kopyala",
        ["Open in CoreFixLib"] = "CoreFixLib içinde aç",
        ["Analyzing PE..."] = "PE çözümleniyor...",
        ["Parsing PE headers and walking imports..."] = "PE başlıkları çözümleniyor, içe aktarımlar izleniyor...",
        ["Audit failed"] = "Denetim başarısız",
        ["CoreFixLib audit failed: "] = "CoreFixLib denetimi başarısız: ",
        ["The PE audit failed."] = "PE denetimi başarısız oldu.",
        ["CoreFixLib diagnostic report copied to clipboard."] =
            "CoreFixLib tanılama raporu panoya kopyalandı.",
        ["Could not copy the report: "] = "Rapor kopyalanamadı: ",
        ["Could not save the report: "] = "Rapor kaydedilemedi: ",
        ["Could not copy the path: "] = "Yol kopyalanamadı: ",
        ["Could not open the file location: "] = "Dosya konumu açılamadı: ",
        ["Executable path copied."] = "Yürütülebilir dosya yolu kopyalandı.",
        ["The executable path is unavailable for this process."] =
            "Bu süreç için yürütülebilir dosya yolu kullanılamıyor.",
        ["Save the CoreFixKit support bundle"] = "CoreFixKit raporunu kaydet",
        ["Support bundle failed: "] = "Rapor oluşturulamadı: ",
        ["ARCHITECTURE & DEPENDENCIES"] = "MİMARİ VE BAĞIMLILIKLAR",
        ["INSTALLED RUNTIMES"] = "KURULU ÇALIŞMA ZAMANI BİLEŞENLERİ",
        ["RECOMMENDATIONS"] = "ÖNERİLER",
        ["FINDINGS"] = "BULGULAR",
        ["COMPONENT"] = "BİLEŞEN",
        ["APPLICATION"] = "UYGULAMA",
        ["DELAY-LOAD"] = "GECİKMELİ YÜKLEME",
        ["LOCAL OVERLAY"] = "YEREL YÜKLEME",
        ["PAGE"] = "SAYFA",
        ["SIZE"] = "BOYUT",
        ["ARCH"] = "MİMARİ",
        ["FILE"] = "DOSYA",
        ["SESSION"] = "OTURUM",
        ["INFO"] = "BİLGİ",
        ["Add folder..."] = "Klasör ekle...",
        ["Add an application folder to be told when a runtime DLL disappears after a Windows update."] =
            "Bir Windows güncellemesinden sonra çalışma zamanı DLL'i kaybolduğunda haber almak için bir uygulama klasörü ekleyin.",
        ["WATCHED APPS & GAMES"] = "İZLENEN UYGULAMALAR VE OYUNLAR",
        ["Select a game or application folder"] = "Oyun veya uygulama klasörü seçin",
        ["Select a game or application folder to watch"] = "İzlenecek oyun veya uygulama klasörünü seçin",
        ["No target is being watched."] = "İzlenen hedef yok.",
        ["CoreFixKit re-checks these targets at start-up and on demand. Only a real change raises a notification."] =
            "CoreFixKit bu hedefleri başlangıçta ve istek üzerine yeniden denetler. Yalnızca gerçek bir değişiklik uyarı üretir.",
        ["Fingerprinting watched targets..."] = "İzlenen hedeflerin parmak izi alınıyor...",
        ["No fingerprint captured yet."] = "Henüz parmak izi alınmadı.",
        ["Official download page"] = "Resmî indirme sayfası",
        ["This component has no official download page."] = "Bu bileşenin resmî indirme sayfası yok.",
        ["Opened the official download page in your browser."] =
            "Resmî indirme sayfası tarayıcınızda açıldı.",
        ["Opening the download page was cancelled."] = "İndirme sayfasını açma iptal edildi.",
        ["Could not open the download page: "] = "İndirme sayfası açılamadı: ",
        ["This will open the official page in your default browser."] =
            "Resmî sayfa varsayılan tarayıcınızda açılacak.",
        ["Continue to open this page in your default browser?"] =
            "Bu sayfa varsayılan tarayıcınızda açılsın mı?",
        ["Open download page"] = "İndirme sayfasını aç",
        ["Open download page?"] = "İndirme sayfası açılsın mı?",
        ["Open in Browser"] = "Tarayıcıda aç",
        ["Download Page"] = "İndirme sayfası",
        ["Cancel download"] = "İndirmeyi iptal et",
        ["Process"] = "Süreç",

        // ---------------------------------------------------------------- CrashFix
        ["CRASH DIARY"] = "ÇÖKME GÜNLÜĞÜ",
        ["RECENT CRASHES"] = "SON ÇÖKMELER",
        ["CRASH SIGNATURE"] = "ÇÖKME İMZASI",
        ["CRASH TRACE"] = "ÇÖKME İZİ",
        ["FAULTING MODULE"] = "HATALI MODÜL",
        ["BUGCHECK PARAMETERS"] = "HATA DENETİMİ PARAMETRELERİ",
        ["RECORDED DRIVERS"] = "KAYITLI SÜRÜCÜLER",
        ["LOCAL DUMP COLLECTION"] = "YEREL DUMP TOPLAMA",
        ["Local dump collection"] = "Yerel dump toplama",
        ["LIVE NTSTATUS"] = "NTSTATUS",
        ["DUMP KIND"] = "DUMP TÜRÜ",
        ["WINDOW TITLE"] = "PENCERE BAŞLIĞI",
        ["EVENT TIME"] = "OLAY ZAMANI",
        ["EXCEPTION"] = "ÖZEL DURUM",
        ["OFFSET"] = "KONUM",
        ["KERNEL"] = "ÇEKİRDEK",
        ["BSOD"] = "MAVİ EKRAN",
        ["MINIDUMP"] = "MİNİDUMP",
        ["WER"] = "WER",
        ["DUMP"] = "DUMP",
        ["LIVE"] = "CANLI",
        ["NO CODE"] = "KOD YOK",
        ["NOT RECORDED"] = "KAYITLI DEĞİL",
        ["NOT ON DISK"] = "DİSKTE YOK",
        ["NOT CONFIGURED"] = "YAPILANDIRILMAMIŞ",
        ["AWAITING CRASH RECORD"] = "ÇÖKME KAYDI BEKLENİYOR",
        ["No crash has been recorded yet. New Windows Error Reporting crashes appear here automatically while the sentinel is on."] =
            "Henüz çökme kaydedilmedi. Gözcü açıkken yeni Windows Hata Raporlama çökmeleri burada otomatik olarak görünür.",
        ["No crash report was found in the Windows Error Reporting archive. Drop a .wer or .dmp file instead."] =
            "Windows Hata Raporlama arşivinde çökme raporu bulunamadı. Bunun yerine bir .wer veya .dmp dosyası bırakın.",
        ["No crash report was found in the WER archive."] =
            "WER arşivinde çökme raporu bulunamadı.",
        ["Scan recent crashes on this PC"] = "Bu bilgisayardaki son çökmeleri tara",
        ["Scanning the Windows Error Reporting archive…"] =
            "Windows Hata Raporlama arşivi taranıyor…",
        ["Crash archive scan failed: "] = "Çökme arşivi taraması başarısız: ",
        ["Analyzing crash record…"] = "Çökme kaydı çözümleniyor…",
        ["Crash analysis complete."] = "Çökme analizi tamamlandı.",
        ["Crash analysis failed: "] = "Çökme analizi başarısız: ",
        ["Crash recorded"] = "Çökme kaydedildi",
        ["Crash detected"] = "Çökme algılandı",
        ["Crash report copied to the clipboard."] = "Çökme raporu panoya kopyalandı.",
        ["Crash report exported."] = "Çökme raporu dışa aktarıldı.",
        ["Export crash report"] = "Çökme raporunu dışa aktar",
        ["Drop a crash record or executable"] = "Çökme kaydı veya yürütülebilir dosya bırakın",
        ["Drop to analyze the crash"] = "Çökmeyi çözümlemek için bırakın",
        ["Open a Windows Error Reporting .wer report or a .dmp minidump"] =
            "Windows Hata Raporlama .wer raporu veya .dmp minidump açın",
        ["Select a crash report or minidump"] = "Çökme raporu veya minidump seçin",
        ["Select report"] = "Rapor seç",
        ["Enable dump collection"] = "Dump toplamayı aç",
        ["Enable (admin)"] = "Aç (yönetici)",
        ["Launch & Monitor"] = "Başlat ve izle",
        ["Monitor .exe"] = "Uygulama izle",
        ["Select an executable to monitor"] = "İzlenecek yürütülebilir dosyayı seçin",
        ["Launch the application and capture its exit status"] =
            "Uygulamayı başlat ve çıkış durumunu yakala",
        ["Launching..."] = "Başlatılıyor...",
        ["Launch failed"] = "Başlatma başarısız",
        ["Launching and monitoring the process (up to 10 seconds)…"] =
            "Süreç başlatılıyor ve izleniyor (en fazla 10 saniye)…",
        ["Monitoring startup and loaded modules."] = "Başlangıç ve yüklenen modüller izleniyor.",
        ["Executable will run with this CoreFixKit session's Administrator privileges."] =
            "Yürütülebilir dosya bu CoreFixKit oturumunun yönetici haklarıyla çalışacak.",
        ["This executable will run with this CoreFixKit session's Administrator privileges."] =
            "Bu yürütülebilir dosya bu CoreFixKit oturumunun yönetici haklarıyla çalışacak.",
        ["Run executable as Administrator"] = "Yürütülebilir dosyayı yönetici olarak çalıştır",
        ["Crash watching continues in the tray. Right-click the tray icon to exit."] =
            "Çökme izleme bildirim alanında sürüyor. Çıkmak için bildirim alanı simgesine sağ tıklayın.",
        ["CoreFixKit is still running"] = "CoreFixKit hâlâ çalışıyor",
        ["The crash record could not be analyzed."] = "Çökme kaydı çözümlenemedi.",
        ["The crash record does not name a faulting module."] =
            "Çökme kaydı hatalı bir modül belirtmiyor.",
        ["The dump did not attribute the faulting address to a loaded driver."] =
            "Dump, hatalı adresi yüklü bir sürücüye bağlamadı.",
        ["The original crash record is no longer on disk; the stored summary is kept."] =
            "Özgün çökme kaydı artık diskte yok; saklanan özet korunuyor.",
        ["The dump folder could not be opened: "] = "Dump klasörü açılamadı: ",
        ["No kernel stack frame could be mapped onto a recorded driver."] =
            "Hiçbir çekirdek yığın çerçevesi kayıtlı bir sürücüye eşlenemedi.",
        ["  Kernel stack: "] = "  Çekirdek yığını: ",
        ["Kernel stack: "] = "Çekirdek yığını: ",
        ["  Windows would otherwise load "] = "  Aksi hâlde Windows şunu yüklerdi: ",
        ["Settings for the crash sentinel"] = "Çökme gözcüsü ayarları",

        // ---------------------------------------------------------------- updates
        ["Update"] = "Güncelleme",
        ["Check for updates"] = "Güncellemeleri denetle",
        ["Check now"] = "Şimdi denetle",
        ["Update status unknown: the GitHub release endpoint is not configured."] =
            "Güncelleme durumu bilinmiyor: GitHub sürüm adresi yapılandırılmamış.",
        ["Update status unknown: a release version could not be compared."] =
            "Güncelleme durumu bilinmiyor: sürüm numarası karşılaştırılamadı.",
        ["Update check failed (HTTP {0}). Try again later."] =
            "Güncelleme denetimi başarısız (HTTP {0}). Daha sonra tekrar deneyin.",
        ["Update available: v{0} — current v{1}"] = "Güncelleme var: v{0} — geçerli v{1}",
        ["Up to date (v{0})"] = "Güncel (v{0})",
        ["Download release"] = "Sürümü indir",
        ["Update now"] = "Şimdi güncelle",
        ["Download & install"] = "İndir ve kur",
        ["Update v{0} is available. Download and install it now."] =
            "v{0} güncellemesi var. Şimdi indirip kurun.",
        ["Downloading the update..."] = "Güncelleme indiriliyor...",
        ["Downloading the update... {0}%"] = "Güncelleme indiriliyor... %{0}",
        ["Starting the installer. CoreFixKit will close."] =
            "Kurulum başlatılıyor. CoreFixKit kapanacak.",
        ["Installing the update... {0}%"] = "Güncelleme kuruluyor... %{0}",
        ["CoreFixKit closes to finish the update..."] =
            "Güncellemeyi tamamlamak için CoreFixKit kapanıyor...",
        ["Update started. CoreFixKit closes now."] =
            "Güncelleme başladı. CoreFixKit şimdi kapanıyor.",
        ["Update installed (v{0})."] = "Güncelleme kuruldu (v{0}).",
        ["The update did not finish. This build is still v{0}."] =
            "Güncelleme tamamlanamadı. Sürüm hâlâ v{0}.",
        ["The update could not be started: "] = "Güncelleme başlatılamadı: ",
        ["No update file is available for this release."] = "Bu sürüm için indirilecek dosya yok.",
        ["The update download address is not valid."] = "Güncelleme indirme adresi geçerli değil.",
        ["The update download failed (HTTP {0})."] = "Güncelleme indirilemedi (HTTP {0}).",
        ["The update file is larger than expected."] = "Güncelleme dosyası beklenenden büyük.",
        ["Update check failed: "] = "Güncelleme denetimi başarısız: ",
        ["Checking GitHub for the latest release..."] = "GitHub'da en son sürüm denetleniyor...",
        ["No release page is available yet."] = "Henüz bir sürüm sayfası yok.",
        ["Could not open the release page: "] = "Sürüm sayfası açılamadı: ",
        ["WHAT'S NEW / ABOUT"] = "YENİLİKLER / HAKKINDA",
        ["CoreFixKit checks GitHub Releases for new versions. by akiyorm"] =
            "CoreFixKit yeni sürümler için GitHub Releases'i denetler. by akiyorm",
        [" combines CoreFixLib native PE diagnostics, runtime repair guidance and the DeleteFix lock/process inspector."] =
            " CoreFixLib yerel PE tanılamasını, çalışma zamanı onarım rehberini ve DeleteFix kilit/süreç inceleyicisini bir araya getirir.",

        // ---------------------------------------------------------------- misc
        ["ACTIONS"] = "İŞLEMLER",
        ["Success"] = "Başarılı",
        ["ERROR"] = "HATA",
        ["WARNING"] = "UYARI",
        ["Protected"] = "Korumalı",
        ["Protected process"] = "Korumalı süreç",
        ["Protected processes"] = "Korumalı süreçler",
        ["processes"] = "süreç",
        ["process"] = "süreç",
        ["services"] = "hizmet",
        ["modules"] = "modül",
        ["drivers"] = "sürücü",
        ["records"] = "kayıt",
        ["record"] = "kayıt",
        ["change(s)"] = "değişiklik",
        ["crash record(s) found."] = "çökme kaydı bulundu.",
        ["watched target(s)"] = "izlenen hedef",
        ["target(s) checked · "] = "hedef denetlendi · ",
        ["dependencies · "] = "bağımlılık · ",
        ["runtimes · fingerprinted "] = "çalışma zamanı · parmak izi alındı ",
        ["crash record"] = "çökme kaydı",
        ["crash records"] = "çökme kaydı",
        ["1 file"] = "1 dosya",
        ["1 record"] = "1 kayıt",
        ["Partial / indeterminate"] = "Kısmi / belirsiz",
        ["Some access checks or scan layers were incomplete."] =
            "Bazı erişim denetimleri veya tarama katmanları tamamlanamadı.",
        ["No owner verified. "] = "Sahip doğrulanamadı. ",
        ["CoreFixKit — Unexpected error"] = "CoreFixKit — Beklenmeyen hata",
        ["An unexpected error occurred:"] = "Beklenmeyen bir hata oluştu:",
        ["A diagnostic log was written to"] = "Tanılama günlüğü şuraya yazıldı:",
        ["Copy the report"] = "Raporu kopyala",
        ["Copy"] = "Kopyala",
        ["Export"] = "Dışa aktar",
        ["Refresh"] = "Yenile",
        ["Search"] = "Ara",
        ["Loading..."] = "Yükleniyor...",
        ["Disable"] = "Kapat",
        ["KERNEL DUMP"] = "ÇEKİRDEK DUMP",
        ["Resolves the faulting module from a .wer report, a .dmp minidump, a kernel dump (MEMORY.DMP / Minidump) or a live NTSTATUS exit."] =
            "Hatalı modülü .wer raporundan, .dmp minidump'tan, çekirdek dump'ından (MEMORY.DMP / Minidump) veya canlı NTSTATUS çıkışından belirler.",
        ["Running with "] = "Çalışıyor: ",
        ["or choose a target below to inspect dependencies & runtimes"] =
            "veya bağımlılıkları ve çalışma zamanlarını görmek için aşağıdakilerden size uygun olanı seçin",
        ["←  New Scan"] = "←  Yeni tarama",
        ["←  New analysis"] = "←  Yeni analiz",
        ["Please wait..."] = "Lütfen bekleyin..."
    };
}
