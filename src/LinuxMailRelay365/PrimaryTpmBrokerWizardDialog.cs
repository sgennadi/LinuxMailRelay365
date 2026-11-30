using System.Drawing;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed class PrimaryTpmBrokerWizardDialog : Form
{
    internal PrimaryTpmBrokerWizardDialog(string host, Size initial, Size minimum,
        Func<Task<PrimaryTpmBrokerInventory>> discover, Func<Task<string>> checkPackage,
        Func<Task<string>> stagePackage, Func<Task<PrimaryTpmBrokerManagedReceipt>> reviewMaintenance,
        Func<Task<PrimaryTpmBrokerAccountIds>> reviewAccountIds, Func<Task<PrimaryTpmBrokerPreparedPlan>> reviewPrepared,
        Func<string,int,Task<PrimaryTpmBrokerPreparedPlan>> prepareCandidate,
        Func<PrimaryTpmBrokerPreparedPlan,Task<PrimaryTpmBrokerManagedReceipt>> applyCandidate,
        Func<Task<PrimaryTpmBrokerInstalledPlan>> reviewInstalled,
        Func<PrimaryTpmBrokerInstalledPlan,Task<PrimaryTpmBrokerManagedReceipt>> rollbackCandidate,
        Func<bool,Task<PrimaryTpmBrokerRebootPlan>> reviewReboot,
        Func<PrimaryTpmBrokerRebootPlan,Task<PrimaryTpmBrokerRebootPlan>> prepareRecovery,
        Func<PrimaryTpmBrokerRebootPlan,Task<string>> executeRecovery, Action guard,
        Func<string,string,string,string> tr, Func<IWin32Window,bool>? updatePackage=null,
        Func<Task<(string Report,PrimaryTpmBrokerInterruptedTarget? Target,PrimaryTpmBrokerInterruptedPrepared? Saved)>>? reviewInterruptedNewBoot=null,
        Func<PrimaryTpmBrokerInterruptedTarget,Task<PrimaryTpmBrokerInterruptedPrepared>>? prepareInterruptedRecovery=null,
        Func<PrimaryTpmBrokerInterruptedPrepared,Task<string>>? executeInterruptedRecovery=null,
        Func<Task<PrimaryTpmBrokerInterruptedProgress>>? reviewInterruptedProgress=null,
        Func<PrimaryTpmBrokerInterruptedProgress,Task<string>>? resumeInterruptedRecovery=null)
    {
        Text=tr("TPM Broker | Мастер установки и восстановления",
            "TPM Broker | Install / Recovery wizard","TPM Broker | אשף התקנה ושחזור");
        StartPosition=FormStartPosition.CenterParent;
        AutoScaleMode=AutoScaleMode.Dpi;
        ClientSize=initial;
        MinimumSize=minimum;
        BackColor=SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        var layout=new TableLayoutPanel { Dock=DockStyle.Fill, ColumnCount=1, RowCount=5,
            Padding=new Padding(12) };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var heading=UiTheme.Text("",heading:true);
        var endpoint=new Label { Text=host,AutoSize=true,Dock=DockStyle.Top };
        var status=UiTheme.Emphasis("",Math.Max(200,initial.Width-40),warning:true);
        var body=new TextBox { Dock=DockStyle.Fill,Multiline=true,ReadOnly=true,
            ScrollBars=ScrollBars.Vertical,WordWrap=true,Font=new Font("Segoe UI",10f) };
        var bar=new FlowLayoutPanel { Dock=DockStyle.Fill, AutoSize=true,WrapContents=true };
        var refresh=UiTheme.Action(tr("Проверить сервер","Inspect server","בדיקת שרת"),true,"check");
        var package=UiTheme.Action(tr("Проверить пакет","Verify package","אימות חבילה"));
        var update=UiTheme.Action(tr("Обновление пакета","Package update","עדכון חבילה"));
        var stage=UiTheme.Action(tr("Deploy (Preview)","Deploy (Preview)","פריסה (ניסיונית)"));
        var maintenance=UiTheme.Action(tr("Проверить обслуживание","Maintenance review","בדיקת תחזוקה"));
        var idsLabel=new Label {AutoSize=true, Text=tr("UID / GID Broker","Broker UID / GID","UID / GID של Broker"),
            Margin=new Padding(8,10,4,0)};
        var ids=new ComboBox {DropDownStyle=ComboBoxStyle.DropDownList,Width=112};
        var prepare=UiTheme.Action(tr("Подготовить (Preview)","Prepare (Preview)","הכנה (ניסיונית)"));
        var prepared=UiTheme.Action(tr("Проверить план","Review prepared plan","בדיקת תכנית מוכנה"));
        var apply=UiTheme.Action(tr("Установить (Preview)","Apply (Preview)","החלה (ניסיונית)"));
        var installed=UiTheme.Action(tr("Проверить установленный Broker","Review installed Broker","בדיקת Broker מותקן"));
        var rollback=UiTheme.Action(tr("Откат (Preview)","Rollback (Preview)","שחזור (ניסיוני)"));
        var reboot=UiTheme.Action(tr("План после перезагрузки","Review after reboot","סקירה לאחר אתחול"));
        var interrupted=UiTheme.Action(tr("Проверить прерванную установку","Review interrupted install","בדיקת התקנה שנקטעה"));
        var interruptedPrepare=UiTheme.Action(tr("Подготовить журнал отката","Prepare interrupted recovery","הכנת יומן שחזור"));
        var interruptedExecute=UiTheme.Action(tr("Выполнить откат","Execute interrupted recovery","ביצוע שחזור התקנה"));
        var progressReview=UiTheme.Action(tr("Проверить прерванный откат","Review interrupted recovery","בדיקת שחזור שנקטע"));
        var progressResume=UiTheme.Action(tr("Продолжить откат","Resume recovery","המשך שחזור"));
        var recoveryPrepare=UiTheme.Action(tr("Подготовить восстановление","Prepare recovery","הכנת שחזור"));
        var recoveryExecute=UiTheme.Action(tr("Выполнить восстановление","Execute recovery","ביצוע שחזור"));
        var back=UiTheme.Action(tr("Назад","Back","חזרה"));
        var next=UiTheme.Action(tr("Далее","Next","הבא"),true);
        var copy=UiTheme.Action(tr("Копировать отчёт","Copy report","העתקת דוח"));
        var close=UiTheme.Action(tr("Закрыть","Close","סגירה"));
        bar.Controls.AddRange([refresh,package,update,stage,maintenance,idsLabel,ids,prepare,prepared,apply,installed,rollback,reboot,interrupted,interruptedPrepare,interruptedExecute,progressReview,progressResume,recoveryPrepare,recoveryExecute,back,next,copy,close]);
        layout.Controls.Add(heading,0,0);layout.Controls.Add(endpoint,0,1);
        layout.Controls.Add(status,0,2);layout.Controls.Add(body,0,3);layout.Controls.Add(bar,0,4);
        Controls.Add(layout);
        CancelButton=close;
        PrimaryTpmBrokerInventory? evidence=null;
        int page=0;
        bool busy=false, failed=false;
        DateTimeOffset observed=default;
        string? packageReport=null, maintenanceReport=null;
        bool packageVerified=false, stageUnknown=false, prepareUnknown=false, applyUnknown=false, rollbackUnknown=false;
        bool recoveryUnknown=false,updateUnknown=false,interruptedCompleted=false;
        PrimaryTpmBrokerInterruptedTarget? interruptedTarget=null;
        PrimaryTpmBrokerInterruptedPrepared? interruptedSaved=null;
        PrimaryTpmBrokerInterruptedProgress? progressPlan=null;
        PrimaryTpmBrokerRebootPlan? recoveryPlan=null;
        PrimaryTpmBrokerInstalledPlan? installedPlan=null;
        PrimaryTpmBrokerPreparedPlan? preparedPlan=null;
        PrimaryTpmBrokerAccountIds? accountIds=null;
        string NL=Environment.NewLine;

        (string title,string guidance) Guidance(PrimaryTpmBrokerWizardPath path) => path switch
        {
            PrimaryTpmBrokerWizardPath.RestoreRouteFirst => (
                tr("Сначала восстановить маршрут Postfix","Restore Postfix route first","יש לשחזר תחילה את נתיב Postfix"),
                tr("Broker ещё используется маршрутом или установлен клиент. Нельзя удалять Broker до проверенного восстановления маршрута и клиента.",
                   "The broker route or client is still present. Do not remove the broker until exact route and client restoration has been reviewed.",
                   "נתיב Broker או הלקוח עדיין קיימים. אין להסיר את Broker לפני בדיקת שחזור הנתיב והלקוח.")),
            PrimaryTpmBrokerWizardPath.ReviewInstall => (
                tr("Подготовка установки","Install review","סקירת התקנה"),
                tr("Компоненты не обнаружены. Нужны нативная проверка идентичности TPM, политики SELinux, пакета и исходного состояния; отсутствие журнала по одному пути недостаточно.",
                   "Components were not observed. Native TPM identity, SELinux policy, package and baseline review are still required; a missing record at one path is insufficient.",
                   "לא זוהו רכיבים. נדרשת בדיקה מקומית של זהות TPM, מדיניות SELinux, החבילה ומצב הבסיס; היעדר יומן בנתיב אחד אינו מספיק.")),
            PrimaryTpmBrokerWizardPath.ReviewPreparedInstall => (
                tr("Установка подготовлена","Prepared installation","התקנה מוכנה"),
                tr("Найден отдельный сохранённый план установки. Перед Apply требуется новая проверка состояния, точного SHA и явное подтверждение. Не создавать второй журнал.",
                   "A prepared installation is recorded. Apply requires fresh state verification, exact plan SHA and explicit approval. Do not create another journal.",
                   "נמצאה תכנית התקנה שמורה. לפני החלה נדרשים אימות מצב, SHA מדויק ואישור מפורש. אין ליצור יומן נוסף.")),
            PrimaryTpmBrokerWizardPath.ReviewSameBootRollback => (
                tr("Восстановление в текущей загрузке","Same-boot rollback review","סקירת שחזור באתחול הנוכחי"),
                tr("Журнал установки относится к текущей загрузке. Требуются точная нативная сверка журнала и отдельное подтверждение отката.",
                   "The install journal refers to this boot. An exact native journal review and separate rollback approval are required.",
                   "יומן ההתקנה שייך לאתחול הנוכחי. נדרשת בדיקה מדויקת ואישור שחזור נפרד.")),
            PrimaryTpmBrokerWizardPath.ReviewPostRebootRollback => (
                tr("Восстановление после перезагрузки","Post-reboot rollback review","סקירת שחזור לאחר אתחול"),
                tr("Нужны новое подтверждение прав TPM, новый план, отдельный защищённый журнал и разрешение на исполнение. Старое разрешение не подходит.",
                   "Review current TPM DAC, a new rollback plan and a separate durable journal; execution needs a distinct approval. The install approval cannot be reused.",
                   "נדרשת בדיקת הרשאות TPM נוכחיות, תכנית חדשה ויומן נפרד; לביצוע דרוש אישור חדש.")),
            PrimaryTpmBrokerWizardPath.ReviewPreparedRecovery => (
                tr("Восстановление подготовлено","Prepared recovery","שחזור מוכן"),
                tr("Найден отдельный журнал восстановления. Проверьте исходный журнал, семь этапов и текущую загрузку. Execute требует отдельного подтверждения.",
                   "A separate recovery journal exists. Review the original history, all seven stages and current boot. Execute requires separate confirmation.",
                   "נמצא יומן שחזור נפרד. יש לבדוק את היומן המקורי, שבעת השלבים והאתחול הנוכחי. לביצוע נדרש אישור נפרד.")),
            PrimaryTpmBrokerWizardPath.InspectInterruptedRecovery => (
                tr("Проверить незавершённую операцию","Inspect interrupted operation","בדיקת פעולה שלא הושלמה"),
                tr("Не начинать новую установку и не повторять откат вслепую. Сначала сверить сохранённый курсор, состояние каждого этапа и текущую загрузку.",
                   "Do not start a new install or blindly repeat rollback. Inspect the saved cursor, each stage and the current boot first.",
                   "אין להתחיל התקנה חדשה או לחזור על השחזור ללא בדיקה. יש לבדוק את היומן, השלבים והאתחול.")),
            PrimaryTpmBrokerWizardPath.ReviewNewBoot => (
                tr("Требуется новое рассмотрение","New boot review required","נדרשת סקירה לאתחול חדש"),
                tr("Сохранённый план восстановления относится к другой загрузке. Не использовать его для изменения системы.",
                   "The saved recovery plan belongs to another boot. Do not use its approval to mutate the host.",
                   "תכנית השחזור שייכת לאתחול אחר. אין להשתמש באישור הישן לשינוי השרת.")),
            PrimaryTpmBrokerWizardPath.VerifyRecordedCompletion => (
                tr("Проверить записанное завершение","Verify recorded completion","אימות השלמה מתועדת"),
                tr("Журнал содержит завершение. Это не доказывает фактическое состояние TPM, политики и маршрута. Требуется независимая нативная проверка.",
                   "The journal records completion. This is not proof of current TPM, policy or route state. Independent native verification is required.",
                   "היומן מציין השלמה. זו אינה הוכחה למצב TPM, המדיניות או הנתיב; נדרש אימות מקומי עצמאי.")),
            PrimaryTpmBrokerWizardPath.ReviewInstalled => (
                tr("Проверить установленный Broker","Review installed broker","סקירת Broker מותקן"),
                tr("Есть признаки установки, но запуск или готовность не подтверждены. Не запускать и не удалять автоматически.",
                   "Installation is recorded, but runtime readiness is not established. Do not start or remove automatically.",
                   "התקנה מתועדת אך מוכנות לא אומתה. אין להפעיל או להסיר אוטומטית.")),
            _ => (tr("Устранить неопределённость","Resolve inventory first","יש לפתור אי ודאות"),
                tr("Обнаружено неполное, неподдерживаемое или противоречивое состояние. Нужны повторная проверка и отдельный разбор.",
                   "Inventory is incomplete, unsupported or conflicting. Reinspect and review the host before planning changes.",
                   "המצב חלקי, לא נתמך או סותר. יש לבדוק את השרת שוב לפני תכנון שינויים."))
        };
        string PackageReport()=>(packageReport ?? tr("Пакет ещё не проверен.","Package not checked.","החבילה טרם אומתה."))+
            (maintenanceReport is null ? "" : NL+NL+maintenanceReport)+
            (accountIds is null ? "" : NL+NL+
                tr("Предварительные UID/GID: ","Observed UID/GID candidates: ","מזהי UID/GID אפשריים: ")+
                (accountIds.Candidates.Length==0 ? tr("нет","none","אין") : string.Join(", ",accountIds.Candidates))+
                NL+tr("Выбрано: ","Selected: ","נבחר: ")+(ids.SelectedItem?.ToString() ?? "—")+NL+
                tr("Не зарезервированы. Нужна проверка файловых владельцев и внешних идентичностей.",
                   "Not reserved. File ownership and external identities still require review.",
                   "לא נשמרו. נדרשת בדיקת בעלות על קבצים וזהויות חיצוניות."));
        void InvalidateReports()
        {
            packageReport=null;maintenanceReport=null;packageVerified=false;
            accountIds=null;preparedPlan=null;installedPlan=null;recoveryPlan=null;
            interruptedTarget=null;interruptedSaved=null;progressPlan=null;ids.Items.Clear();
        }
        string Summary(PrimaryTpmBrokerInventory i)
        {
            var g=Guidance(PrimaryTpmBrokerWizardPlan.Recommend(i));
            return host+NL+observed.ToString("u")+NL+NL+g.title+NL+g.guidance+NL+NL+
                i.Report+NL+NL+PackageReport()+NL+NL+tr(
                    "Экспериментальная установка и восстановление. Маршрут Postfix не изменяется. После перезагрузки нужен отдельный план восстановления. Отчёт не является разрешением.",
                    "Experimental installation and recovery. Postfix routing is unchanged. Recovery after reboot requires a separate plan. The report is not an approval.",
                    "התקנה ושחזור ניסיוניים. נתיב Postfix אינו משתנה. לאחר אתחול נדרשת תכנית שחזור נפרדת. הדוח אינו אישור.");
        }
        void Render()
        {
            heading.Text=(page+1)+"/3  "+(page switch {
                0=>tr("Обнаружение","Discovery","גילוי"),
                1=>tr("Следующий безопасный шаг","Next safe step","השלב הבטוח הבא"),
                _=>tr("Обзор и ограничения","Review and limitations","סקירה ומגבלות")
            });
            status.Text=busy ? tr("Выполняется проверка…","Inspecting…","מתבצעת בדיקה…") :
                updateUnknown ? tr("Результат обновления неизвестен. Изменения заблокированы.",
                    "Package update outcome unknown. Writes are blocked.",
                    "תוצאת עדכון החבילה אינה ידועה. שינויים חסומים.") :
                recoveryUnknown ? tr("Результат Recovery неизвестен. Изменения заблокированы в этом окне.",
                    "Recovery outcome unknown. Recovery writes are blocked in this dialog.",
                    "תוצאת השחזור אינה ידועה. פעולות כתיבה לשחזור חסומות בחלון זה.") :
                interruptedCompleted ? tr("Откат подтверждён. Новые изменения в этом окне заблокированы.",
                    "Interrupted rollback verified. Further writes are blocked in this dialog.",
                    "השחזור אומת. שינויים נוספים חסומים בחלון זה.") :
                failed ? tr("Проверка не подтверждена. Повторите обнаружение.","Inspection not verified. Inspect again.","הבדיקה לא אומתה. יש לבדוק שוב.") :
                tr("Preview — управляемая установка Broker","Preview — managed Broker installation","ניסוי — התקנת Broker מנוהלת");
            if(evidence is { } i)
            {
                var g=Guidance(PrimaryTpmBrokerWizardPlan.Recommend(i));
                body.Text=page==0 ? i.Report+NL+NL+PackageReport() : page==1 ? g.title+NL+NL+g.guidance+NL+NL+
                    tr("До изменений необходимы остановленный Postfix, пустые очереди, исключительное обслуживание, проверенный пакет и отдельное разрешение.",
                       "Before changes: stopped Postfix, empty queues, exclusive maintenance, verified package and separate approval are required.",
                       "לפני שינוי נדרשים Postfix כבוי, תורים ריקים, תחזוקה בלעדית, חבילה מאומתת ואישור נפרד.")+NL+NL+PackageReport() :
                    Summary(i);
            }
            else body.Text=failed ?
                tr("Нет проверенного отчёта для текущего подключения.","No verified report for the current connection.","אין דוח מאומת עבור החיבור הנוכחי.")+NL+NL+PackageReport() :
                tr("Начните с проверки Linux. Ничего не будет установлено или изменено.",
                   "Inspect Linux first. Nothing will be installed or changed.",
                   "יש לבדוק תחילה את Linux. דבר לא יותקן או ישתנה.");
            refresh.Enabled=close.Enabled=!busy;
            package.Enabled=!busy && evidence is not null;
            stage.Visible=maintenance.Visible=page==1;
            prepared.Visible=page==1 && evidence is { } preparedEvidence &&
                PrimaryTpmBrokerWizardPlan.Recommend(preparedEvidence)==PrimaryTpmBrokerWizardPath.ReviewPreparedInstall;
            prepared.Enabled=prepared.Visible && !busy && packageVerified;
            stage.Enabled=!busy && !stageUnknown && !packageVerified && evidence is { } stageEvidence &&
                PrimaryTpmBrokerWizardPlan.CanStageCandidate(stageEvidence);
            maintenance.Enabled=!busy && packageVerified && evidence is { } reviewEvidence &&
                PrimaryTpmBrokerWizardPlan.CanReviewMaintenance(reviewEvidence);
            idsLabel.Visible=ids.Visible=page==1 && accountIds is not null && accountIds.Candidates.Length>0;
            ids.Enabled=!busy && ids.Visible;
            prepare.Visible=page==1 && evidence is { } prepareEvidence && PrimaryTpmBrokerWizardPlan.CanStageCandidate(prepareEvidence);
            prepare.Enabled=prepare.Visible && !busy && !prepareUnknown && packageVerified &&
                accountIds is { } selectedIds && ids.SelectedItem is int selectedId && selectedIds.Candidates.Contains(selectedId);
            apply.Visible=page==2 && evidence is { } applyEvidence &&
                PrimaryTpmBrokerWizardPlan.Recommend(applyEvidence)==PrimaryTpmBrokerWizardPath.ReviewPreparedInstall;
            apply.Enabled=apply.Visible && !busy && !applyUnknown && packageVerified && preparedPlan is not null;
            bool sameBoot=evidence is { } installedEvidence &&
                PrimaryTpmBrokerWizardPlan.CanReviewSameBootRollback(installedEvidence);
            installed.Visible=page>=1 && sameBoot;
            installed.Enabled=installed.Visible && !busy && packageVerified;
            rollback.Visible=page==2 && sameBoot;
            rollback.Enabled=rollback.Visible && !busy && !rollbackUnknown && packageVerified && installedPlan is not null;
            bool newRecovery=evidence is { } rebootEvidence && PrimaryTpmBrokerWizardPlan.CanPrepareRecovery(rebootEvidence);
            bool savedRecovery=evidence is { } savedEvidence && PrimaryTpmBrokerWizardPlan.CanReviewPreparedRecovery(savedEvidence);
            reboot.Text=savedRecovery?tr("Проверить журнал восстановления","Review prepared recovery","בדיקת שחזור מוכן"):
                tr("План после перезагрузки","Review after reboot","סקירה לאחר אתחול");
            reboot.Visible=page>=1 && (newRecovery || savedRecovery);
            reboot.Enabled=reboot.Visible && !busy && packageVerified;
            recoveryPrepare.Visible=page==2 && newRecovery;
            recoveryPrepare.Enabled=recoveryPrepare.Visible && !busy && !recoveryUnknown && packageVerified &&
                recoveryPlan is {RecoveryJournal:null};
            recoveryExecute.Visible=page==2 && savedRecovery;
            recoveryExecute.Enabled=recoveryExecute.Visible && !busy && !recoveryUnknown && packageVerified &&
                recoveryPlan is {RecoveryJournal:not null};
            bool interruptedReview=reviewInterruptedNewBoot is not null && evidence is { } interruptedEvidence &&
                PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(interruptedEvidence);
            interrupted.Visible=page>=1 && interruptedReview;
            interrupted.Enabled=interrupted.Visible && !busy && packageVerified && interruptedSaved is null && progressPlan is null && !interruptedCompleted;
            interruptedPrepare.Visible=page==2 && interruptedReview && prepareInterruptedRecovery is not null &&
                interruptedTarget is not null && interruptedSaved is null && progressPlan is null;
            interruptedPrepare.Enabled=interruptedPrepare.Visible && !busy && packageVerified &&
                !recoveryUnknown && !interruptedCompleted;
            interruptedExecute.Visible=page==2 && interruptedReview && executeInterruptedRecovery is not null &&
                interruptedSaved is {ReviewSha:not null} && progressPlan is null;
            interruptedExecute.Enabled=interruptedExecute.Visible && !busy && packageVerified &&
                !recoveryUnknown && !interruptedCompleted;
            progressReview.Visible=page>=1 && reviewInterruptedProgress is not null &&
                evidence is { } progressEvidence && PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(progressEvidence);
            progressReview.Enabled=progressReview.Visible && !busy && packageVerified && !interruptedCompleted;
            progressResume.Visible=page==2 && progressReview.Visible && resumeInterruptedRecovery is not null &&
                progressPlan is {CanResume:true};
            progressResume.Enabled=progressResume.Visible && !busy && packageVerified &&
                !updateUnknown && !recoveryUnknown && !interruptedCompleted;
            if(newRecovery || savedRecovery || interruptedReview || progressReview.Visible)stage.Visible=maintenance.Visible=false;
            back.Enabled=!busy && page>0;
            next.Enabled=!busy && evidence is not null && page<2;
            copy.Enabled=!busy && evidence is not null && page==2;
            update.Visible=updatePackage is not null && page==0;
            update.Enabled=update.Visible && !busy && !updateUnknown && evidence is not null &&
                !stageUnknown && !prepareUnknown && !applyUnknown && !rollbackUnknown && !recoveryUnknown;
            if(updateUnknown || recoveryUnknown || interruptedCompleted)
                update.Enabled=stage.Enabled=prepare.Enabled=apply.Enabled=rollback.Enabled=
                    recoveryPrepare.Enabled=recoveryExecute.Enabled=interruptedPrepare.Enabled=interruptedExecute.Enabled=progressResume.Enabled=false;
        }
        bool CheckContext()
        {
            try { guard();return true; }
            catch { evidence=null;InvalidateReports();failed=true;page=0;Render();return false; }
        }
        refresh.Click+=async (_,_)=>{
            if(busy) return;
            // Old observations are invalidated before every request, even if
            // the new SSH request is refused or loses the connection.
            evidence=null;InvalidateReports();failed=false;page=0;busy=true;Render();
            try
            {
                guard();
                var receipt=await discover();
                guard();
                evidence=receipt;observed=DateTimeOffset.UtcNow;
            }
            catch { failed=true;evidence=null; }
            finally { busy=false;if(!IsDisposed) Render(); }
        };
        update.Click+=(_,_)=>{
            if(!update.Enabled || updatePackage is null || !CheckContext())return;
            InvalidateReports();busy=true;page=0;Render();
            try {guard();updateUnknown=updatePackage(this);guard();}
            catch {updateUnknown=true;}
            finally
            {
                evidence=null;InvalidateReports();failed=updateUnknown;
                busy=false;if(!IsDisposed)Render();
                if(!updateUnknown && !IsDisposed)refresh.PerformClick();
            }
        };
        package.Click+=async (_,_)=>{
            if(busy || evidence is null || !CheckContext())return;
            InvalidateReports();busy=true;page=0;Render();
            try
            {
                guard();
                var report=await checkPackage();
                guard();
                packageReport=DateTimeOffset.UtcNow.ToString("u")+NL+report;
                packageVerified=true;stageUnknown=false;
            }
            catch
            {
                packageReport=tr("Пакет не подтверждён. Проверьте наличие и соответствие версии. Изменений не запрашивалось.",
                    "Package not verified. Check its presence and build version. No changes requested.",
                    "החבילה לא אומתה. יש לבדוק נוכחות וגרסה. לא התבקשו שינויים.");
                CheckContext();
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        stage.Click+=async (_,_)=>{
            if(busy || updateUnknown || stageUnknown || packageVerified || evidence is not { } i ||
                !PrimaryTpmBrokerWizardPlan.CanStageCandidate(i) || !CheckContext())return;
            string message=host+NL+NL+"/opt/linuxmailrelay365/primary-tpm-broker-candidate"+NL+NL+tr(
                "Разместить экспериментальный неподписанный пакет из этого приложения? Существующие файлы не заменяются. Установка Broker и изменение служб не выполняются.",
                "Place the experimental unsigned package from this application? Existing files will not be replaced. Broker installation and service changes are not requested.",
                "לפרוס את החבילה הניסיונית הלא חתומה מיישום זה? קבצים קיימים לא יוחלפו. לא תבוצע התקנת Broker או שינוי שירותים.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            if(!CheckContext())return;
            InvalidateReports();busy=true;stageUnknown=true;page=1;Render();
            try
            {
                guard();
                string result=await stagePackage();
                guard();
                var current=await discover();
                guard();
                var report=await checkPackage();
                guard();
                evidence=current;observed=DateTimeOffset.UtcNow;packageVerified=true;stageUnknown=false;
                packageReport=result+NL+observed.ToString("u")+NL+report;
            }
            catch
            {
                evidence=null;failed=true;page=0;
                InvalidateReports();
                packageReport=tr("Размещение не подтверждено. Проверьте сервер и пакет; автоматического повтора нет.",
                    "Placement not verified. Reinspect server and package; no automatic retry.",
                    "הפריסה לא אומתה. יש לבדוק את השרת והחבילה; אין ניסיון חוזר אוטומטי.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        maintenance.Click+=async (_,_)=>{
            if(busy || !packageVerified || evidence is not { } i ||
                !PrimaryTpmBrokerWizardPlan.CanReviewMaintenance(i) || !CheckContext())return;
            maintenanceReport=null;accountIds=null;preparedPlan=null;installedPlan=null;ids.Items.Clear();busy=true;Render();
            try
            {
                guard();
                string digest;
                if(PrimaryTpmBrokerWizardPlan.CanStageCandidate(i))
                {
                    var found=await reviewAccountIds();
                    guard();
                    accountIds=found;
                    ids.Items.AddRange(found.Candidates.Select(n=>(object)n).ToArray());
                    if(ids.Items.Count>0)ids.SelectedIndex=0;
                    digest=found.Maintenance;
                }
                else
                {
                    var receipt=await reviewMaintenance();
                    guard();
                    digest=receipt.Maintenance;
                }
                maintenanceReport=DateTimeOffset.UtcNow.ToString("u")+NL+"Maintenance SHA-256: "+digest+NL+
                    tr("Состояние обслуживания проверено. Требуется отдельное административное окно; это не разрешение на установку.",
                       "Maintenance observed. An independent administrative maintenance window is required; this is not installation approval.",
                       "מצב התחזוקה נבדק. נדרש חלון תחזוקה נפרד; זה אינו אישור התקנה.");
            }
            catch
            {
                InvalidateReports();
                maintenanceReport=tr("Проверка обслуживания не подтверждена. Проверьте пакет и сервер снова.",
                    "Maintenance not verified. Inspect package and server again.",
                    "התחזוקה לא אומתה. יש לבדוק שוב את החבילה והשרת.");
                CheckContext();
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        prepare.Click+=async (_,_)=>{
            if(busy || updateUnknown || prepareUnknown || !packageVerified || accountIds is not { } reviewedIds ||
                ids.SelectedItem is not int selected || !reviewedIds.Candidates.Contains(selected) ||
                evidence is not { } i || !PrimaryTpmBrokerWizardPlan.CanStageCandidate(i) || !CheckContext())return;
            string message=host+NL+NL+"UID / GID: "+selected+NL+"Maintenance SHA-256: "+reviewedIds.Maintenance+NL+NL+tr(
                "Создать защищённый журнал и скомпилировать политику SELinux для проверки плана? Подтвердите, что Postfix остановлен, окно обслуживания исключительное, внешние идентичности и владельцы файлов для этих ID проверены. Broker не устанавливается. Apply потребует отдельного разрешения.",
                "Create the private journal and compile SELinux policy for plan review? Confirm stopped Postfix, an exclusive maintenance window, and independent file ownership/external identity review for these IDs. This does not install Broker. Apply needs separate approval.",
                "ליצור יומן פרטי ולקמפל מדיניות SELinux לצורך בדיקת התכנית? יש לאשר ש-Postfix כבוי, חלון התחזוקה בלעדי, ובעלות הקבצים והזהויות החיצוניות עבור המזהים נבדקו. Broker לא יותקן. להחלה נדרש אישור נפרד.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes || !CheckContext())return;
            InvalidateReports();busy=true;prepareUnknown=true;Render();
            try
            {
                guard();
                var report=await prepareCandidate(reviewedIds.Maintenance,selected);
                guard();
                var current=await discover();
                guard();
                if(PrimaryTpmBrokerWizardPlan.Recommend(current)!=PrimaryTpmBrokerWizardPath.ReviewPreparedInstall)
                    throw new InvalidDataException("Prepared inventory not verified.");
                var verified=await checkPackage();
                guard();
                evidence=current;observed=DateTimeOffset.UtcNow;packageVerified=true;
                packageReport=verified;preparedPlan=report;maintenanceReport=observed.ToString("u")+NL+report.Report;
                prepareUnknown=false;page=2;
            }
            catch
            {
                evidence=null;failed=true;page=0;InvalidateReports();
                maintenanceReport=tr("Результат Prepare неизвестен. Проверьте журнал на сервере. Повторная подготовка в этом окне заблокирована.",
                    "Prepare outcome unknown. Inspect the journal on the host. Repeat preparation in this dialog is blocked.",
                    "תוצאת ההכנה אינה ידועה. יש לבדוק את היומן בשרת. הכנה חוזרת בחלון זה חסומה.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        prepared.Click+=async (_,_)=>{
            if(busy || !packageVerified || evidence is not { } i ||
                PrimaryTpmBrokerWizardPlan.Recommend(i)!=PrimaryTpmBrokerWizardPath.ReviewPreparedInstall ||
                !CheckContext())return;
            maintenanceReport=null;preparedPlan=null;busy=true;Render();
            try
            {
                guard();
                var report=await reviewPrepared();
                guard();
                preparedPlan=report;
                maintenanceReport=DateTimeOffset.UtcNow.ToString("u")+NL+report.Report;
                page=2;
            }
            catch
            {
                InvalidateReports();
                maintenanceReport=tr("План не подтверждён. Не выполнять Apply; повторите диагностику.",
                    "Prepared plan not verified. Do not Apply; reinspect the host.",
                    "התכנית לא אומתה. אין לבצע החלה; יש לבדוק שוב.");
                CheckContext();
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        apply.Click+=async (_,_)=>{
            if(busy || updateUnknown || applyUnknown || !packageVerified || preparedPlan is not { } reviewed ||
                evidence is not { } i || PrimaryTpmBrokerWizardPlan.Recommend(i)!=PrimaryTpmBrokerWizardPath.ReviewPreparedInstall ||
                !CheckContext())return;
            string message=host+NL+NL+"Plan SHA-256: "+reviewed.Approval+NL+
                "UID / GID: "+reviewed.Uid+" / "+reviewed.Gid+NL+NL+tr(
                "Установить TPM Broker по проверенному плану? Будут созданы системная учётная запись, runtime, политика SELinux, правила TPM и systemd-служба. Подтвердите продолжающееся исключительное обслуживание, проверку владельцев файлов и внешних идентичностей. Postfix останется остановлен; маршрут и Microsoft 365 не изменяются. Откат в текущей загрузке требует отдельной проверки и подтверждения.",
                "Install TPM Broker using the reviewed plan? This creates the dedicated account, runtime, SELinux policy, TPM rules and systemd service. Confirm continued exclusive maintenance and independent file ownership/external identity review. Postfix remains stopped; routing and Microsoft 365 are unchanged. Same-boot rollback requires a separate review and confirmation.",
                "להתקין TPM Broker לפי התכנית שנבדקה? ייווצרו חשבון ייעודי, סביבת ריצה, מדיניות SELinux, כללי TPM ושירות systemd. יש לאשר תחזוקה בלעדית ובדיקת בעלות וזהויות חיצוניות. Postfix יישאר כבוי; הניתוב ו-Microsoft 365 לא ישתנו. שחזור באתחול הנוכחי מחייב בדיקה ואישור נפרדים.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes || !CheckContext())return;
            InvalidateReports();busy=true;applyUnknown=true;Render();
            try
            {
                guard();
                var receipt=await applyCandidate(reviewed);
                guard();
                var current=await discover();
                guard();
                if(PrimaryTpmBrokerWizardPlan.Recommend(current)!=PrimaryTpmBrokerWizardPath.ReviewSameBootRollback)
                    throw new InvalidDataException("Installed inventory not independently verified.");
                var verified=await checkPackage();
                guard();
                evidence=current;observed=DateTimeOffset.UtcNow;packageVerified=true;
                packageReport=verified;maintenanceReport=observed.ToString("u")+NL+
                    tr("Broker установлен; семь этапов и подпись при запуске проверены.",
                       "Broker installed; seven native stages and startup signing verified.",
                       "Broker הותקן; שבעה שלבים וחתימת אתחול אומתו.")+NL+
                    "Journal SHA-256: "+receipt.Journal+NL+
                    tr("Доставка почты не проверялась. Postfix не запускался.",
                       "Mail delivery not tested. Postfix was not started.",
                       "מסירת דואר לא נבדקה. Postfix לא הופעל.");
                applyUnknown=false;page=2;
            }
            catch
            {
                evidence=null;failed=true;page=0;InvalidateReports();
                maintenanceReport=tr("Результат Apply неизвестен. Проверьте журнал и состояние всех этапов. Повтор Apply в этом окне заблокирован.",
                    "Apply outcome unknown. Inspect the journal and every stage. Repeat Apply in this dialog is blocked.",
                    "תוצאת ההחלה אינה ידועה. יש לבדוק את היומן וכל השלבים. החלה חוזרת בחלון זה חסומה.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        installed.Click+=async (_,_)=>{
            if(busy || !packageVerified || evidence is not { } i ||
                !PrimaryTpmBrokerWizardPlan.CanReviewSameBootRollback(i) || !CheckContext())return;
            installedPlan=null;maintenanceReport=null;busy=true;Render();
            try
            {
                guard();
                var report=await reviewInstalled();
                guard();
                installedPlan=report;
                maintenanceReport=DateTimeOffset.UtcNow.ToString("u")+NL+report.Report;
                page=2;
            }
            catch
            {
                InvalidateReports();
                maintenanceReport=tr("Установленный план не подтверждён. Не выполнять откат.",
                    "Installed plan not verified. Do not roll back.","התכנית המותקנת לא אומתה. אין לבצע שחזור.");
                CheckContext();
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        rollback.Click+=async (_,_)=>{
            if(busy || updateUnknown || rollbackUnknown || !packageVerified || installedPlan is not { } reviewed ||
                evidence is not { } i || !PrimaryTpmBrokerWizardPlan.CanReviewSameBootRollback(i) ||
                !CheckContext())return;
            string message=host+NL+NL+reviewed.Report+NL+NL+tr(
                "Выполнить обратные семь этапов установки по этому журналу? Подтвердите исключительное обслуживание, остановленный Postfix и отсутствие потребителей Broker. Права TPM, политика, служба и учётная запись будут восстановлены до исходного состояния. Журнал и пакет сохраняются. После перезагрузки этот режим запрещён.",
                "Reverse the seven installation stages for this exact journal? Confirm exclusive maintenance, stopped Postfix and no Broker consumers. TPM permissions, policy, service and account will return to their reviewed baseline. Journal and package are retained. This mode is forbidden after reboot.",
                "לבטל את שבעת שלבי ההתקנה עבור יומן זה? יש לאשר תחזוקה בלעדית, Postfix כבוי והיעדר צרכני Broker. הרשאות TPM, המדיניות, השירות והחשבון יוחזרו למצב המקורי. היומן והחבילה יישמרו. מצב זה אסור לאחר אתחול.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes || !CheckContext())return;
            InvalidateReports();busy=true;rollbackUnknown=true;Render();
            try
            {
                guard();
                var receipt=await rollbackCandidate(reviewed);
                guard();
                var current=await discover();
                guard();
                if(current.Install!="rolled_back" || current.BootRelation!="same_boot" ||
                   PrimaryTpmBrokerWizardPlan.Recommend(current)!=PrimaryTpmBrokerWizardPath.VerifyRecordedCompletion)
                    throw new InvalidDataException("Restored inventory not independently verified.");
                var verified=await checkPackage();
                guard();
                evidence=current;observed=DateTimeOffset.UtcNow;packageVerified=true;
                packageReport=verified;
                maintenanceReport=observed.ToString("u")+NL+
                    tr("Откат завершён: исходные состояния семи этапов проверены. Журнал сохранён.",
                       "Rollback complete: seven original stage states verified. Journal retained.",
                       "השחזור הושלם: מצבי המקור של שבעת השלבים אומתו. היומן נשמר.")+NL+
                    "Journal SHA-256: "+receipt.Journal+NL+
                    tr("Postfix не запускался, почта не отправлялась.",
                       "Postfix was not started; no mail was sent.",
                       "Postfix לא הופעל ולא נשלח דואר.");
                rollbackUnknown=false;page=2;
            }
            catch
            {
                evidence=null;failed=true;page=0;InvalidateReports();
                maintenanceReport=tr("Результат Rollback неизвестен. Проверьте журнал и Linux. Повторный откат в этом окне заблокирован.",
                    "Rollback outcome unknown. Inspect journal and Linux. Repeat rollback in this dialog is blocked.",
                    "תוצאת השחזור אינה ידועה. יש לבדוק את היומן ואת Linux. שחזור חוזר בחלון זה חסום.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        reboot.Click+=async (_,_)=>{
            if(busy || !packageVerified || evidence is not { } i ||
                !(PrimaryTpmBrokerWizardPlan.CanPrepareRecovery(i) ||
                  PrimaryTpmBrokerWizardPlan.CanReviewPreparedRecovery(i)) || !CheckContext())return;
            bool preparedRecovery=PrimaryTpmBrokerWizardPlan.CanReviewPreparedRecovery(i);
            maintenanceReport=null;installedPlan=null;preparedPlan=null;recoveryPlan=null;busy=true;Render();
            try
            {
                guard();
                var report=await reviewReboot(preparedRecovery);
                guard();
                if((report.RecoveryJournal is not null)!=preparedRecovery)
                    throw new InvalidDataException("Recovery review state changed.");
                recoveryPlan=report;
                maintenanceReport=DateTimeOffset.UtcNow.ToString("u")+NL+report.Report;
                page=2;
            }
            catch
            {
                InvalidateReports();
                maintenanceReport=tr("План восстановления не подтверждён. Не использовать старое разрешение.",
                    "Recovery plan not verified. Do not reuse an earlier approval.",
                    "תכנית השחזור לא אומתה. אין להשתמש באישור קודם.");
                CheckContext();
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        interrupted.Click+=async (_,_)=>{
            if(busy || !packageVerified || reviewInterruptedNewBoot is null ||
                evidence is not { } i || !PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(i) ||
                !CheckContext())return;
            maintenanceReport=null;installedPlan=null;preparedPlan=null;recoveryPlan=null;
            interruptedTarget=null;interruptedSaved=null;progressPlan=null;busy=true;Render();
            try
            {
                guard();
                var reviewed=await reviewInterruptedNewBoot();
                guard();
                if(reviewed.Target is not null && reviewed.Saved is not null)
                    throw new InvalidDataException("Conflicting interrupted recovery review.");
                interruptedTarget=reviewed.Saved is null?reviewed.Target:null;
                interruptedSaved=reviewed.Saved;
                maintenanceReport=DateTimeOffset.UtcNow.ToString("u")+NL+reviewed.Report;
                page=2;
            }
            catch
            {
                InvalidateReports();
                maintenanceReport=tr("Проверка прерванной установки не подтверждена. Изменения недоступны.",
                    "Interrupted installation review not verified. Changes are unavailable.",
                    "בדיקת ההתקנה שנקטעה לא אומתה. שינויים אינם זמינים.");
                CheckContext();
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        interruptedPrepare.Click+=async (_,_)=>{
            if(!interruptedPrepare.Enabled || busy || updateUnknown || recoveryUnknown || interruptedCompleted ||
                !packageVerified || prepareInterruptedRecovery is null || interruptedTarget is not { } reviewed ||
                interruptedSaved is not null || evidence is not { } i ||
                !PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(i) || !CheckContext())return;
            string message=host+NL+NL+reviewed.Report+NL+NL+tr(
                "Создать отдельный журнал для подтверждённого частичного отката? Исключите другие менеджеры и потребителей TPM. Postfix должен быть остановлен, очереди пусты. Это не выполнение отката.",
                "Create the independent journal for the reviewed partial rollback? Exclude other managers and TPM consumers. Postfix must be stopped and queues empty. This does not execute rollback.",
                "ליצור יומן נפרד לשחזור החלקי שנבדק? יש למנוע שימוש של מנהלים וצרכני TPM אחרים. יש לעצור את Postfix ולרוקן תורים. פעולה זו אינה מבצעת שחזור.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes || !CheckContext())return;
            InvalidateReports();busy=true;recoveryUnknown=true;Render();
            try
            {
                guard();
                var saved=await prepareInterruptedRecovery(reviewed);
                guard();
                if(!saved.Target.SameReview(reviewed) || saved.ReviewSha is null)
                    throw new InvalidDataException("Prepared interrupted recovery not independently verified.");
                var verified=await checkPackage();
                guard();
                packageVerified=true;packageReport=verified;interruptedSaved=saved;
                maintenanceReport=DateTimeOffset.UtcNow.ToString("u")+NL+saved.Report;
                recoveryUnknown=false;page=2;failed=false;
            }
            catch
            {
                evidence=null;failed=true;page=0;InvalidateReports();
                maintenanceReport=tr("Результат подготовки неизвестен. Не создавайте второй журнал. Проверьте Linux вручную.",
                    "Prepare outcome unknown. Do not create a second journal. Inspect Linux manually.",
                    "תוצאת ההכנה אינה ידועה. אין ליצור יומן נוסף. יש לבדוק את Linux ידנית.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        interruptedExecute.Click+=async (_,_)=>{
            if(!interruptedExecute.Enabled || busy || updateUnknown || recoveryUnknown || interruptedCompleted ||
                !packageVerified || executeInterruptedRecovery is null ||
                interruptedSaved is not {ReviewSha:not null} reviewed || evidence is not { } i ||
                !PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(i) || !CheckContext())return;
            string message=host+NL+NL+reviewed.Report+NL+NL+tr(
                "Выполнить только подтверждённые обратные этапы этого журнала? Подтвердите остановленный Postfix, пустые очереди, исключительное обслуживание и отсутствие потребителей TPM. Исходный журнал сохраняется. Повтор запрещён.",
                "Execute only the reviewed reverse stages for this journal? Confirm stopped Postfix, empty queues, exclusive maintenance and no TPM consumers. Original history is retained. Retry is forbidden.",
                "לבצע רק את שלבי השחזור שנבדקו עבור יומן זה? יש לאשר Postfix כבוי, תורים ריקים, תחזוקה בלעדית והיעדר צרכני TPM. היומן המקורי יישמר. ניסיון חוזר אסור.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes || !CheckContext())return;
            InvalidateReports();busy=true;recoveryUnknown=true;Render();
            try
            {
                guard();
                string journal=await executeInterruptedRecovery(reviewed);
                guard();
                if(!PrimaryMailboxOfflineClient.IsSha(journal) || journal==reviewed.JournalSha)
                    throw new InvalidDataException("Final interrupted recovery journal not verified.");
                var current=await discover();
                guard();
                if(current.Mode!="enforcing" || current.Route!="legacy" || current.ClientFiles!="absent" ||
                    current.BrokerFiles!="absent" || current.UnitFile!="absent" || current.UdevRule!="absent" ||
                    current.Service!="not_found" || current.TpmDevice!="present")
                    throw new InvalidDataException("Independent restored runtime inventory not verified.");
                var verified=await checkPackage();
                guard();
                evidence=current;observed=DateTimeOffset.UtcNow;packageVerified=true;packageReport=verified;
                maintenanceReport=observed.ToString("u")+NL+tr(
                    "Подтверждён откат проверенных этапов. Исходный журнал сохранён, поэтому он по-прежнему может показывать прерванную установку.",
                    "Reviewed reverse stages verified. Original history is retained and may still report the interrupted install.",
                    "שלבי השחזור שנבדקו אומתו. היומן המקורי נשמר ולכן עשוי עדיין להציג התקנה שנקטעה.")+
                    NL+"Final recovery journal SHA-256: "+journal+NL+tr(
                    "Postfix не запускался. Физический TPM, будущая загрузка и доставка почты не проверены.",
                    "Postfix was not started. Physical TPM, future boot and mail delivery are unverified.",
                    "Postfix לא הופעל. TPM פיזי, אתחול עתידי ומסירת דואר לא אומתו.");
                interruptedCompleted=true;recoveryUnknown=false;page=2;failed=false;
            }
            catch
            {
                evidence=null;failed=true;page=0;InvalidateReports();
                maintenanceReport=tr("Результат отката неизвестен. Проверьте журнал и Linux. Не повторяйте выполнение.",
                    "Interrupted recovery outcome unknown. Inspect journal and Linux. Do not retry execution.",
                    "תוצאת השחזור אינה ידועה. יש לבדוק את היומן ואת Linux. אין לבצע שוב.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        progressReview.Click+=async (_,_)=>{
            if(!progressReview.Enabled || busy || !packageVerified || reviewInterruptedProgress is null ||
                evidence is not { } i || !PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(i) ||
                !CheckContext())return;
            maintenanceReport=null;installedPlan=null;preparedPlan=null;recoveryPlan=null;
            interruptedTarget=null;interruptedSaved=null;progressPlan=null;busy=true;Render();
            try
            {
                guard();
                var reviewed=await reviewInterruptedProgress();
                guard();
                progressPlan=reviewed;
                maintenanceReport=DateTimeOffset.UtcNow.ToString("u")+NL+reviewed.Report;
                if(!reviewed.CanResume)interruptedCompleted=true;
                page=2;failed=false;
            }
            catch
            {
                InvalidateReports();
                maintenanceReport=tr("Прерванный откат не подтверждён. Не повторяйте операции. Проверьте журнал и текущую загрузку.",
                    "Interrupted recovery was not verified. Do not repeat operations. Inspect the journal and current boot.",
                    "השחזור שנקטע לא אומת. אין לחזור על פעולות. יש לבדוק את היומן ואת האתחול הנוכחי.");
                CheckContext();
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        progressResume.Click+=async (_,_)=>{
            if(!progressResume.Enabled || busy || updateUnknown || recoveryUnknown || interruptedCompleted ||
                !packageVerified || resumeInterruptedRecovery is null || reviewInterruptedProgress is null ||
                progressPlan is not {CanResume:true} reviewed || evidence is not { } i ||
                !PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(i) || !CheckContext())return;
            string message=host+NL+NL+reviewed.Report+NL+NL+tr(
                "Продолжить только оставшиеся подтверждённые этапы в этой загрузке? Postfix должен быть остановлен, очереди пусты. Исключите другие менеджеры и потребителей TPM. Новое подтверждение обязательно.",
                "Resume only the remaining reviewed stages on this boot? Postfix must be stopped and queues empty. Exclude all other managers and TPM consumers. A new approval is mandatory.",
                "להמשיך רק את השלבים הנותרים שנבדקו באתחול זה? יש לעצור את Postfix ולרוקן תורים. יש למנוע שימוש של מנהלים וצרכני TPM אחרים. נדרש אישור חדש.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes || !CheckContext())return;
            InvalidateReports();busy=true;recoveryUnknown=true;Render();
            try
            {
                guard();
                string journal=await resumeInterruptedRecovery(reviewed);
                guard();
                if(!PrimaryMailboxOfflineClient.IsSha(journal) || journal==reviewed.JournalSha)
                    throw new InvalidDataException("Final recovery journal not verified.");
                var terminal=await reviewInterruptedProgress();
                guard();
                if(terminal.CanResume || terminal.JournalSha!=journal || terminal.ProposalSha!=reviewed.ProposalSha ||
                    terminal.Boot!=reviewed.Boot || terminal.Manifest!=reviewed.Manifest)
                    throw new InvalidDataException("Independent terminal recovery review changed.");
                var current=await discover();
                guard();
                if(current.Mode!="enforcing" || current.Route!="legacy" || current.ClientFiles!="absent" ||
                    current.BrokerFiles!="absent" || current.UnitFile!="absent" || current.UdevRule!="absent" ||
                    current.Service!="not_found" || current.TpmDevice!="present")
                    throw new InvalidDataException("Restored runtime inventory not verified.");
                var verified=await checkPackage();
                guard();
                evidence=current;observed=DateTimeOffset.UtcNow;packageVerified=true;packageReport=verified;
                maintenanceReport=observed.ToString("u")+NL+terminal.Report;
                interruptedCompleted=true;recoveryUnknown=false;page=2;failed=false;
            }
            catch
            {
                evidence=null;failed=true;page=0;InvalidateReports();
                maintenanceReport=tr("Результат продолжения отката неизвестен. Проверьте журнал. Не повторяйте выполнение.",
                    "Resume outcome unknown. Inspect the journal. Do not repeat execution.",
                    "תוצאת המשך השחזור אינה ידועה. יש לבדוק את היומן. אין לבצע שוב.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        recoveryPrepare.Click+=async (_,_)=>{
            if(busy || updateUnknown || recoveryUnknown || !packageVerified || recoveryPlan is not {RecoveryJournal:null} reviewed ||
                evidence is not { } i || !PrimaryTpmBrokerWizardPlan.CanPrepareRecovery(i) || !CheckContext())return;
            string message=host+NL+NL+"Boot ID: "+reviewed.CurrentBoot+NL+"Proposal SHA-256: "+reviewed.Proposal+NL+NL+tr(
                "Создать отдельный журнал восстановления для этого плана? Подтвердите остановленный Postfix, пустые очереди и исключительное обслуживание. Права TPM, службы и политика на этом этапе не меняются.",
                "Create the separate recovery journal for this plan? Confirm stopped Postfix, empty queues and exclusive maintenance. This step does not change TPM permissions, services or policy.",
                "ליצור יומן שחזור נפרד לתכנית זו? יש לאשר Postfix כבוי, תורים ריקים ותחזוקה בלעדית. שלב זה אינו משנה הרשאות TPM, שירותים או מדיניות.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes || !CheckContext())return;
            InvalidateReports();busy=true;recoveryUnknown=true;Render();
            try
            {
                guard();
                var saved=await prepareRecovery(reviewed);
                guard();
                if(saved.RecoveryJournal is null || !saved.SameReview(reviewed))
                    throw new InvalidDataException("Prepared recovery differs from approved review.");
                var current=await discover();
                guard();
                if(!PrimaryTpmBrokerWizardPlan.CanReviewPreparedRecovery(current))
                    throw new InvalidDataException("Prepared recovery inventory not verified.");
                var verified=await checkPackage();
                guard();
                evidence=current;observed=DateTimeOffset.UtcNow;packageVerified=true;
                packageReport=verified;recoveryPlan=saved;maintenanceReport=observed.ToString("u")+NL+saved.Report;
                recoveryUnknown=false;page=2;failed=false;
            }
            catch
            {
                evidence=null;failed=true;page=0;InvalidateReports();
                maintenanceReport=tr("Результат подготовки неизвестен. Проверьте сохранённый журнал. Повторные изменения Recovery в этом окне заблокированы.",
                    "Recovery Prepare outcome unknown. Inspect the saved journal. Further recovery writes in this dialog are blocked.",
                    "תוצאת ההכנה אינה ידועה. יש לבדוק את היומן. פעולות כתיבה נוספות לשחזור חסומות בחלון זה.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        recoveryExecute.Click+=async (_,_)=>{
            if(busy || updateUnknown || recoveryUnknown || !packageVerified || recoveryPlan is not {RecoveryJournal:not null} reviewed ||
                evidence is not { } i || !PrimaryTpmBrokerWizardPlan.CanReviewPreparedRecovery(i) || !CheckContext())return;
            string message=host+NL+NL+"Boot ID: "+reviewed.CurrentBoot+NL+"Recovery journal SHA-256: "+reviewed.RecoveryJournal+NL+
                "Reverse plan SHA-256: "+reviewed.ReversePlan+NL+NL+tr(
                "Выполнить семь этапов отката? Будут восстановлены права TPM, политика SELinux, служба, runtime и учётная запись. Подтвердите исключительное обслуживание, остановленный Postfix, пустые очереди и отсутствие потребителей Broker. Исходный журнал сохраняется. Автоматический повтор запрещён.",
                "Execute the seven reverse stages? TPM permissions, SELinux policy, service, runtime and account will be restored. Confirm exclusive maintenance, stopped Postfix, empty queues and no Broker consumers. The original journal is retained. Automatic retry is forbidden.",
                "לבצע שבעה שלבי שחזור? הרשאות TPM, מדיניות SELinux, השירות, סביבת הריצה והחשבון ישוחזרו. יש לאשר תחזוקה בלעדית, Postfix כבוי, תורים ריקים והיעדר צרכני Broker. היומן המקורי יישמר. ניסיון חוזר אוטומטי אסור.");
            if(MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)!=DialogResult.Yes || !CheckContext())return;
            InvalidateReports();busy=true;recoveryUnknown=true;Render();
            try
            {
                guard();
                string journal=await executeRecovery(reviewed);
                guard();
                var current=await discover();
                guard();
                if(current.Install!="installed" || current.BootRelation!="different_boot" ||
                    current.Recovery!="recorded_complete" || current.Remaining!=0 ||
                    PrimaryTpmBrokerWizardPlan.Recommend(current)!=PrimaryTpmBrokerWizardPath.VerifyRecordedCompletion)
                    throw new InvalidDataException("Restored recovery inventory not independently verified.");
                var verified=await checkPackage();
                guard();
                evidence=current;observed=DateTimeOffset.UtcNow;packageVerified=true;packageReport=verified;
                maintenanceReport=observed.ToString("u")+NL+tr(
                    "Откат после перезагрузки завершён: семь этапов проверены, исходный журнал сохранён.",
                    "Post-reboot rollback complete: seven stages verified, original journal retained.",
                    "השחזור לאחר אתחול הושלם: שבעה שלבים אומתו, היומן המקורי נשמר.")+NL+
                    "Recovery journal SHA-256: "+journal+NL+tr(
                    "Postfix не запускался. Доставка почты и права TPM после будущей перезагрузки не проверены.",
                    "Postfix was not started. Mail delivery and future-boot TPM permissions are not verified.",
                    "Postfix לא הופעל. מסירת דואר והרשאות TPM לאחר אתחול עתידי לא אומתו.");
                recoveryUnknown=false;page=2;failed=false;
            }
            catch
            {
                evidence=null;failed=true;page=0;InvalidateReports();
                maintenanceReport=tr("Результат отката неизвестен. Проверьте журнал и Linux. Повторные изменения Recovery в этом окне заблокированы.",
                    "Recovery Execute outcome unknown. Inspect the journal and Linux. Further recovery writes in this dialog are blocked.",
                    "תוצאת השחזור אינה ידועה. יש לבדוק את היומן ואת Linux. פעולות כתיבה נוספות לשחזור חסומות בחלון זה.");
            }
            finally {busy=false;if(!IsDisposed)Render();}
        };
        ids.SelectedIndexChanged+=(_,_)=>{if(!busy && accountIds is not null)Render();};
        back.Click+=(_,_)=>{if(!busy && page>0 && CheckContext()){page--;Render();}};
        next.Click+=(_,_)=>{if(!busy && evidence is not null && page<2 && CheckContext()){page++;Render();}};
        copy.Click+=(_,_)=>{
            if(busy || !CheckContext() || evidence is not { } i) return;
            try { Clipboard.SetText(Summary(i)); }
            catch { MessageBox.Show(this,tr("Не удалось скопировать отчёт.","Could not copy report.","לא ניתן להעתיק את הדוח."),Text); }
        };
        close.Click+=(_,_)=>{if(!busy) Close();};
        FormClosing+=(_,e)=>{if(busy)e.Cancel=true;};
        ClientSizeChanged+=(_,_)=>{
            int width=Math.Max(160,layout.ClientSize.Width-layout.Padding.Horizontal-8);
            heading.MaximumSize=endpoint.MaximumSize=status.MaximumSize=new Size(width,0);
        };
        Shown+=(_,_)=>{refresh.PerformClick();};
        Render();
    }
}
