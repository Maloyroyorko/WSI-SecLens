"""Small native desktop client; processes explicit local files."""
import base64,json,sys,tkinter as tk
from pathlib import Path
from tkinter import ttk,filedialog,messagebox
from engine import analyze,MODULES
from reports import report,FORMATS
from seclens_cli import read,save,as_json
from advanced import compare
def main():
    root=tk.Tk();root.title("WSI SecLens | Web Security Insights");root.geometry("880x640")
    root.minsize(680,480)
    frame=ttk.Frame(root,padding=20);frame.pack(fill="both",expand=True)
    ttk.Label(frame,text="WSI SecLens",font=("TkDefaultFont",22,"bold")).pack(anchor="w")
    ttk.Label(frame,text="Local artifact analysis • Maloy Roy Orko").pack(anchor="w",pady=(0,12))
    row=ttk.Frame(frame);row.pack(fill="x");module=tk.StringVar(value=MODULES[0]);ttk.Combobox(row,textvariable=module,values=MODULES,state="readonly",width=25).pack(side="left")
    consent=tk.BooleanVar();ttk.Checkbutton(frame,text="I have permission to analyze this artifact.",variable=consent).pack(anchor="w")
    status=tk.StringVar(value="Open an artifact to begin.");ttk.Label(frame,textvariable=status).pack(anchor="w")
    result=tk.Text(frame,wrap="word",font=("TkFixedFont",11));result.pack(fill="both",expand=True,pady=12);result.configure(state="disabled");snapshots=[]
    def show(x):result.configure(state="normal");result.delete("1.0","end");result.insert("1.0",as_json(x).decode());result.configure(state="disabled")
    def process():
        if not consent.get():messagebox.showerror("Permission","Confirm permission first.");return
        path=filedialog.askopenfilename(filetypes=[("JSON artifact","*.json"),("All files","*")])
        if not path:return
        try:
            if len(snapshots)>=30:raise ValueError()
            value=analyze({"schema_version":1,"authorized":True,"module":module.get(),"data":read(path)})
            if len(as_json(snapshots+[value]))>300000:raise ValueError()
            snapshots.append(value);show(value);status.set(f"{len(snapshots)} minimized snapshots in this session.")
        except Exception:messagebox.showerror("Analysis","Invalid or oversized artifact.")
    ttk.Button(row,text="Open and analyze JSON",command=process).pack(side="left",padx=8)
    fmt=tk.StringVar(value="pdf");buttons=ttk.Frame(frame);buttons.pack(fill="x")
    ttk.Combobox(buttons,values=sorted(FORMATS),textvariable=fmt,state="readonly",width=10).pack(side="left")
    def export():
        if not snapshots:messagebox.showerror("Reports","Analyze at least one artifact.");return
        path=filedialog.asksaveasfilename(defaultextension="."+fmt.get())
        if not path:return
        try:
            r=report({"format":fmt.get(),"project":{"name":"Local desktop review"},"snapshots":snapshots,"module":"all"});save(path,base64.b64decode(r["bytes_base64"]));status.set("Report saved.")
        except Exception:messagebox.showerror("Report","Cannot save report. Choose a new output file.")
    def diff():
        if len(snapshots)<2:return
        try:show(compare(snapshots[-2],snapshots[-1]));status.set("Compared last two snapshots.")
        except Exception:messagebox.showerror("Compare","Select two consecutive snapshots of the same module.")
    ttk.Button(buttons,text="Download full report",command=export).pack(side="left",padx=8)
    ttk.Button(buttons,text="Compare latest",command=diff).pack(side="left",padx=8)
    ttk.Button(buttons,text="Clear session",command=lambda:(snapshots.clear(),show({}),status.set("Session cleared."))).pack(side="left")
    if len(sys.argv)==3 and sys.argv[1]=="--smoke-test":
        # Disposable synthetic test: exercise initialization and the installed analysis engine.
        root.update_idletasks()
        value=analyze({"schema_version":1,"authorized":True,"module":"headers","data":{"headers":{"Cache-Control":"no-store"}}})
        show(value);root.update()
        with Path(sys.argv[2]).open("x",encoding="utf-8") as f:
            json.dump({"window_initialized":bool(root.winfo_exists()),"artifact_analysis":value["module"]=="headers"},f)
        root.destroy()
        return
    root.mainloop()
if __name__=="__main__":main()
