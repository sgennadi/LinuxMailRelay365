using System.Drawing;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed class PrimaryTpmBrokerUpdateDialog : Form
{
    internal bool OutcomeUnknown { get; private set; }
    internal PrimaryTpmBrokerUpdateDialog(string host,Size initial,Size minimum,Action guard,
        Func<string,Task<string>> stage,Func<string,bool,Task<PrimaryTpmBrokerUpdatePlan>> review,
        Func<string,PrimaryTpmBrokerUpdatePlan,Task<string>> exchange,
        Func<string,string,string,string> tr)
    {
        Text=tr("TPM Broker | Обновление пакета","TPM Broker | Package update","TPM Broker | עדכון חבילה");
        StartPosition=FormStartPosition.CenterParent;
        AutoScaleMode=AutoScaleMode.Dpi;
        ClientSize=initial;MinimumSize=minimum;
        BackColor=SystemInformation.HighContrast?SystemColors.Window:UiTheme.Canvas;
        string local=PrimaryTpmBrokerPackageClient.EmbeddedManifestSha();
        var layout=new TableLayoutPanel {Dock=DockStyle.Fill,ColumnCount=1,RowCount=5,Padding=new Padding(12)};
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        for(int n=0;n<3;n++)layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var heading=UiTheme.Text(host,heading:true);
        var instructions=UiTheme.Emphasis(tr(
            "Введите SHA-256 старого пакета из доверенной предыдущей сборки, а не из манифеста на сервере. Разрешены только изменения проверяющего модуля.",
            "Enter the old package SHA-256 from a trusted previous build, not the remote manifest. Only verifier-only changes are eligible.",
            "יש להזין SHA-256 של החבילה הקודמת ממקור מהימן, לא מהמניפסט בשרת. מותר לשנות רק את רכיב האימות."),
            Math.Max(160,initial.Width-40),warning:true);
        var old=new TextBox {Dock=DockStyle.Fill,MaxLength=64,Font=new Font("Consolas",10f)};
        var report=new TextBox {Dock=DockStyle.Fill,Multiline=true,ReadOnly=true,WordWrap=true,ScrollBars=ScrollBars.Vertical};
        var bar=new FlowLayoutPanel {Dock=DockStyle.Fill,AutoSize=true,WrapContents=true};
        var upload=UiTheme.Action(tr("Подготовить","Stage","הכנה"));
        var forward=UiTheme.Action(tr("Проверить обновление","Review update","בדיקת עדכון"));
        var reverse=UiTheme.Action(tr("Проверить возврат","Review restore","בדיקת החזרה"));
        var apply=UiTheme.Action(tr("Переключить","Switch","החלפה"),true);
        var close=UiTheme.Action(tr("Закрыть","Close","סגירה"));
        bar.Controls.AddRange([upload,forward,reverse,apply,close]);
        layout.Controls.Add(heading,0,0);layout.Controls.Add(instructions,0,1);
        layout.Controls.Add(old,0,2);layout.Controls.Add(report,0,3);layout.Controls.Add(bar,0,4);
        Controls.Add(layout);CancelButton=close;
        bool busy=false;
        PrimaryTpmBrokerUpdatePlan? plan=null;
        string NL=Environment.NewLine;
        string Describe(PrimaryTpmBrokerUpdatePlan p)=>string.Join(NL,new[]{
            (p.Reverse?"Restore":"Update")+" | "+(p.CanSwitch?"eligible for explicit review":"blocked"),
            "Active SHA-256: "+p.Previous,"Target SHA-256: "+p.Target,
            "Review SHA-256: "+p.ReviewSha,"Exchange slot: "+p.Slot,
            "History: "+p.HistoryState,"History SHA-256: "+(p.HistorySha??"n/a"),
            "Source bindings match: "+(p.SourcesMatch?.ToString()??"n/a"),
            "Changed files: "+p.ChangedFiles,
            "No runtime migration. No service or journal changes. Preview only."});
        string Input()=>old.Text.Trim().ToLowerInvariant();
        void Render()
        {
            bool valid=PrimaryMailboxOfflineClient.IsSha(Input()) && Input()!=local;
            old.Enabled=!busy;
            upload.Enabled=!busy && valid && !OutcomeUnknown;
            forward.Enabled=reverse.Enabled=!busy && valid;
            apply.Enabled=!busy && valid && !OutcomeUnknown && plan is {CanSwitch:true};
            apply.Text=plan is {Reverse:true}?tr("Вернуть пакет","Restore package","החזרת חבילה"):
                tr("Переключить пакет","Switch package","החלפת חבילה");
            close.Enabled=!busy;
        }
        void Invalidate()
        {
            plan=null;
            report.Text="Embedded candidate SHA-256: "+local+NL+NL+(OutcomeUnknown?
                tr("Результат предыдущей операции неизвестен. Изменения заблокированы в этом окне.",
                   "Previous write outcome unknown. Writes are blocked in this dialog.",
                   "תוצאת הפעולה הקודמת אינה ידועה. שינויים חסומים בחלון זה."):"");
        }
        async Task Inspect(bool back)
        {
            if(busy || !PrimaryMailboxOfflineClient.IsSha(Input()) || Input()==local)return;
            string previous=Input();Invalidate();busy=true;Render();
            try
            {
                guard();
                var result=await review(previous,back);
                guard();plan=result;report.Text=Describe(result);
                if(OutcomeUnknown)report.AppendText(NL+NL+"Previous outcome unknown; writes remain blocked.");
            }
            catch {plan=null;report.Text+="\r\nReview refused or not verified. No changes requested.";}
            finally {busy=false;if(!IsDisposed)Render();}
        }
        old.TextChanged+=(_,_)=>{Invalidate();Render();};
        upload.Click+=async (_,_)=>{
            if(busy || OutcomeUnknown || !PrimaryMailboxOfflineClient.IsSha(Input()) || Input()==local)return;
            string previous=Input();
            if(MessageBox.Show(this,host+NL+NL+tr(
                "Разместить новый пакет рядом со старым? Действующий пакет и службы не меняются.",
                "Stage the embedded candidate beside the existing package? Active files and services remain unchanged.",
                "להכין את החבילה לצד הקיימת? הקבצים הפעילים והשירותים לא ישתנו.")+NL+previous+NL+local,
                Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            Invalidate();busy=true;OutcomeUnknown=true;Render();
            try
            {
                guard();string result=await stage(previous);guard();
                plan=await review(previous,false);guard();
                OutcomeUnknown=false;report.Text=result+NL+NL+Describe(plan);
            }
            catch {plan=null;report.Text+="\r\nStage outcome unknown. No automatic retry; inspect both packages.";}
            finally {busy=false;if(!IsDisposed)Render();}
        };
        forward.Click+=async (_,_)=>await Inspect(false);
        reverse.Click+=async (_,_)=>await Inspect(true);
        apply.Click+=async (_,_)=>{
            if(busy || OutcomeUnknown || plan is not {CanSwitch:true} selected)return;
            string previous=Input();
            if(MessageBox.Show(this,host+NL+NL+Describe(selected)+NL+NL+tr(
                "Подтвердите исключение всех других менеджеров пакетов и операций с Broker. Атомарно обменять два пакета? Старый пакет сохраняется.",
                "Confirm all other package managers and Broker operations are excluded. Atomically exchange the two packages? The previous package is retained.",
                "יש לאשר שאין מנהלי חבילות או פעולות Broker נוספות. להחליף את שתי החבילות אטומית? החבילה הקודמת נשמרת."),
                Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            Invalidate();busy=true;OutcomeUnknown=true;Render();
            try
            {
                guard();var current=await review(previous,selected.Reverse);guard();
                if(current!=selected)throw new InvalidDataException("Update review changed.");
                string result=await exchange(previous,current);guard();
                var opposite=await review(previous,!selected.Reverse);guard();
                if(opposite.Previous!=selected.Target || opposite.Target!=selected.Previous ||
                    opposite.HistoryState!=selected.HistoryState || opposite.HistorySha!=selected.HistorySha ||
                    opposite.SourcesMatch!=selected.SourcesMatch || opposite.Slot!=selected.Slot)
                    throw new InvalidDataException("Switched package pair not independently verified.");
                OutcomeUnknown=false;plan=opposite;report.Text=result+NL+NL+Describe(opposite);
            }
            catch {plan=null;report.Text+="\r\nExchange outcome unknown. Inspect both packages. Writes blocked; no automatic retry.";}
            finally {busy=false;if(!IsDisposed)Render();}
        };
        close.Click+=(_,_)=>{if(!busy)Close();};
        FormClosing+=(_,e)=>{if(busy)e.Cancel=true;};
        ClientSizeChanged+=(_,_)=>heading.MaximumSize=instructions.MaximumSize=
            new Size(Math.Max(160,layout.ClientSize.Width-layout.Padding.Horizontal-8),0);
        Invalidate();Render();
    }
}
