import { requireElectronModule } from "./electron-runtime.js";

export interface StatusPopoverWindow {
  isDestroyed(): boolean;
  isVisible(): boolean;
  show(): void;
  focus(): void;
  hide(): void;
  close(): void;
  loadHtml(html: string): Promise<void>;
  setPosition?(x: number, y: number): void;
}

export interface StatusPopoverWindowFactory {
  createPopoverWindow(options: {
    title: string;
    width: number;
    height: number;
  }): StatusPopoverWindow;
  quitApp(): void;
}

export function createElectronWindowFactory(): StatusPopoverWindowFactory {
  return {
    createPopoverWindow(options): StatusPopoverWindow {
      const { BrowserWindow } = requireElectronModule();
      const win = new BrowserWindow({
        title: options.title,
        width: options.width,
        height: options.height,
        resizable: false,
        minimizable: false,
        maximizable: false,
        fullscreenable: false,
        show: false,
        webPreferences: {
          contextIsolation: true,
          nodeIntegration: false,
          sandbox: true,
          webviewTag: false,
          allowRunningInsecureContent: false,
        },
      });
      win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
      win.webContents.on("will-navigate", (event, url) => {
        if (!url.startsWith("data:text/html")) {
          event.preventDefault();
        }
      });
      return {
        isDestroyed: () => win.isDestroyed(),
        isVisible: () => win.isVisible(),
        show: () => win.show(),
        focus: () => win.focus(),
        hide: () => win.hide(),
        close: () => win.close(),
        setPosition: (x: number, y: number) => win.setPosition(x, y),
        loadHtml: async (html: string) => {
          const encoded = Buffer.from(html, "utf8").toString("base64");
          await win.loadURL(`data:text/html;charset=utf-8;base64,${encoded}`);
        },
      };
    },
    quitApp(): void {
      const { app } = requireElectronModule();
      app.quit();
    },
  };
}
