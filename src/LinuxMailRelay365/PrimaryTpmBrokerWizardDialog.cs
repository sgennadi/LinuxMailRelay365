using System.Drawing;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed class PrimaryTpmBrokerWizardDialog : Form
{
    internal PrimaryTpmBrokerWizardDialog(string host, Size initial, Size minimum,
        Func<Task<PrimaryTpmBrokerInventory>> discover, Func<Task<string>> checkPackage,
        Func<Task<string>> stagePackage, Func<Task<PrimaryTpmBrokerManagedReceipt>> reviewMaintenance,
        Func<Task<PrimaryTpmBrokerAccountIds>> reviewAccountIds, Func<Task<string>> reviewPrepared, Action guard,
        Func<string,string,string,string> tr)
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
        var stage=UiTheme.Action(tr("Deploy (Preview)","Deploy (Preview)","פריסה (ניסיונית)"));
        var maintenance=UiTheme.Action(tr("Проверить обслуживание","Maintenance review","בדיקת תחזוקה"));
        var idsLabel=new Label {AutoSize=true, Text=tr("UID / GID Broker","Broker UID / GID","UID / GID של Broker"),
            Margin=new Padding(8,10,4,0)};
        var ids=new ComboBox {DropDownStyle=ComboBoxStyle.DropDownList,Width=112};
        var prepared=UiTheme.Action(tr("Проверить план","Review prepared plan","בדיקת תכנית מוכנה"));
        var back=UiTheme.Action(tr("Назад","Back","חזרה"));
        var next=UiTheme.Action(tr("Далее","Next","הבא"),true);
        var copy=UiTheme.Action(tr("Копировать отчёт","Copy report","העתקת דוח"));
        var close=UiTheme.Action(tr("Закрыть","Close","סגירה"));
        bar.Controls.AddRange([refresh,package,stage,maintenance,idsLabel,ids,prepared,back,next,copy,close]);
        layout.Controls.Add(heading,0,0);layout.Controls.Add(endpoint,0,1);
        layout.Controls.Add(status,0,2);layout.Controls.Add(body,0,3);layout.Controls.Add(bar,0,4);
        Controls.Add(layout);
        CancelButton=close;
        PrimaryTpmBrokerInventory? evidence=null;
        int page=0;
        bool busy=false, failed=false;
        DateTimeOffset observed=default;
        string? packageReport=null, maintenanceReport=null;
        bool packageVerified=false, stageUnknown=false;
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
            accountIds=null;ids.Items.Clear();
        }
        string Summary(PrimaryTpmBrokerInventory i)
        {
            var g=Guidance(PrimaryTpmBrokerWizardPlan.Recommend(i));
            return host+NL+observed.ToString("u")+NL+NL+g.title+NL+g.guidance+NL+NL+
                i.Report+NL+NL+PackageReport()+NL+NL+tr(
                    "Deploy размещает только экспериментальные файлы. Отчёт не является разрешением. Install / Apply / Rollback не подключены.",
                    "Deploy only places experimental package files. This report is not an approval. Install / Apply / Rollback are not connected.",
                    "פריסה מציבה קבצים ניסיוניים בלבד. הדוח אינו אישור. פעולות התקנה, החלה ושחזור אינן מחוברות.");
        }
        void Render()
        {
            heading.Text=(page+1)+"/3  "+(page switch {
                0=>tr("Обнаружение","Discovery","גילוי"),
                1=>tr("Следующий безопасный шаг","Next safe step","השלב הבטוח הבא"),
                _=>tr("Обзор и ограничения","Review and limitations","סקירה ומגבלות")
            });
            status.Text=busy ? tr("Выполняется проверка…","Inspecting…","מתבצעת בדיקה…") :
                failed ? tr("Проверка не подтверждена. Повторите обнаружение.","Inspection not verified. Inspect again.","הבדיקה לא אומתה. יש לבדוק שוב.") :
                tr("Preview — только размещение пакета и диагностика","Preview — package placement and diagnostics only","ניסוי — פריסת חבילה ובדיקות בלבד");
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
            back.Enabled=!busy && page>0;
            next.Enabled=!busy && evidence is not null && page<2;
            copy.Enabled=!busy && evidence is not null && page==2;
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
            if(busy || stageUnknown || packageVerified || evidence is not { } i ||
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
            maintenanceReport=null;accountIds=null;ids.Items.Clear();busy=true;Render();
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
        prepared.Click+=async (_,_)=>{
            if(busy || !packageVerified || evidence is not { } i ||
                PrimaryTpmBrokerWizardPlan.Recommend(i)!=PrimaryTpmBrokerWizardPath.ReviewPreparedInstall ||
                !CheckContext())return;
            maintenanceReport=null;busy=true;Render();
            try
            {
                guard();
                string report=await reviewPrepared();
                guard();
                maintenanceReport=DateTimeOffset.UtcNow.ToString("u")+NL+report;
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
