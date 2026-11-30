#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

@interface AppDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, WKUIDelegate, WKNavigationDelegate, WKScriptMessageHandler>
@property NSWindow *window;
@property WKWebView *webView;
@property NSTask *ownedBackend;
@property NSFileHandle *backendLog;
@property BOOL stopping;
@end

@implementation AppDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)note {
    WKWebViewConfiguration *configuration = [WKWebViewConfiguration new];
    [configuration.userContentController addScriptMessageHandler:self name:@"exportReportPDF"];
    [configuration.userContentController addScriptMessageHandler:self name:@"exportReportJSON"];
    self.webView = [[WKWebView alloc] initWithFrame:NSZeroRect configuration:configuration];
    self.webView.UIDelegate = self; self.webView.navigationDelegate = self;
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,1440,900) styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"FORENXAI"; self.window.minSize = NSMakeSize(850,600);
    self.window.contentView = self.webView; self.window.delegate = self;
    [self.window center]; [self.window makeKeyAndOrderFront:nil]; [NSApp activateIgnoringOtherApps:YES];
    [self.webView loadHTMLString:@"<body style='background:#0b1528;color:#e8eefc;font:16px -apple-system;padding:40px'>Starting FORENXAI…</body>" baseURL:nil];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{ [self startAndLoad]; });
}
- (NSString *)projectDirectory {
    NSString *override = NSProcessInfo.processInfo.environment[@"FORENXAI_PROJECT_ROOT"];
    if (override.length) return override.stringByStandardizingPath;
    NSString *bundlePath = [NSBundle mainBundle].bundleURL.URLByResolvingSymlinksInPath.path;
    return [[bundlePath stringByDeletingLastPathComponent] stringByDeletingLastPathComponent];
}
- (NSDictionary *)request:(NSString *)path {
    NSURL *url = [NSURL URLWithString:[@"http://127.0.0.1:8000" stringByAppendingString:path]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url]; req.timeoutInterval = 1;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSDictionary *result = nil;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if ([response isKindOfClass:NSHTTPURLResponse.class] && data) result = @{@"status":@(((NSHTTPURLResponse *)response).statusCode), @"body":data};
        dispatch_semaphore_signal(sem);
    }] resume];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)))) return nil;
    return result;
}
// 0 unavailable, 1 ready, 2 different service, 3 missing Mac UI, 4 old model.
- (NSInteger)probe {
    NSDictionary *root = [self request:@"/"]; if (!root) return 0;
    NSDictionary *json = [NSJSONSerialization JSONObjectWithData:root[@"body"] options:0 error:nil];
    if ([root[@"status"] integerValue] != 200 || ![json isKindOfClass:NSDictionary.class] || ![json[@"application"] isEqual:@"FORENXAI Backend"]) return 2;
    if (![json[@"model_id"] isEqual:@"exploratory-five-class-xgboost-adaptive"]) return 4;
    NSDictionary *ui = [self request:@"/mac/"];
    return ui && [ui[@"status"] integerValue] == 200 ? 1 : 3;
}
- (void)error:(NSString *)message {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.stopping) return;
        NSAlert *alert = [NSAlert new]; alert.messageText = @"FORENXAI could not start"; alert.informativeText = message; alert.alertStyle = NSAlertStyleWarning;
        [alert addButtonWithTitle:@"Quit"]; [alert runModal]; [NSApp terminate:nil];
    });
}
- (void)openInterface {
    dispatch_async(dispatch_get_main_queue(), ^{ [self.webView loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:8000/mac/"] cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:30.0]]; });
}
- (void)startAndLoad {
    NSInteger state = [self probe];
    if (state == 1) { [self openInterface]; return; }
    if (state == 2) { [self error:@"Port 8000 is used by another service. Stop it, then reopen FORENXAI."]; return; }
    if (state == 3) { [self error:@"The running FORENXAI backend does not serve the Mac interface. Stop the older backend and reopen this app."]; return; }
    if (state == 4) { [self error:@"An older FORENXAI backend is already running. Close it, then reopen this app to use the five-class model."]; return; }
    NSString *project = self.projectDirectory;
    NSString *backend = [project stringByAppendingPathComponent:@"backend"];
    NSString *python = [backend stringByAppendingPathComponent:@".venv/bin/python"];
    if (![NSFileManager.defaultManager isExecutableFileAtPath:python] || ![NSFileManager.defaultManager fileExistsAtPath:[backend stringByAppendingPathComponent:@"run_backend.py"]]) {
        [self error:[NSString stringWithFormat:@"Cannot find the backend or its Python environment in %@. Keep the app in the project's macos folder, or set FORENXAI_PROJECT_ROOT. Install backend dependencies in backend/.venv.", backend]]; return;
    }
    NSString *logPath = [project stringByAppendingPathComponent:@"macos/backend.log"];
    [NSFileManager.defaultManager createFileAtPath:logPath contents:nil attributes:nil];
    NSFileHandle *log = [NSFileHandle fileHandleForWritingAtPath:logPath];
    if (!log) { [self error:[NSString stringWithFormat:@"Cannot write startup log at %@.", logPath]]; return; }
    [log seekToEndOfFile];
    NSTask *task = [NSTask new]; task.executableURL = [NSURL fileURLWithPath:python]; task.arguments = @[@"run_backend.py"]; task.currentDirectoryURL = [NSURL fileURLWithPath:backend isDirectory:YES]; task.standardOutput = log; task.standardError = log;
    NSError *err = nil;
    @synchronized (self) {
        if (self.stopping) { [log closeFile]; return; }
        if (![task launchAndReturnError:&err]) { [log closeFile]; [self error:[NSString stringWithFormat:@"Could not start backend: %@. Check %@.", err.localizedDescription, logPath]]; return; }
        self.ownedBackend = task; self.backendLog = log;
    }
    for (NSInteger i = 0; i < 60; i++) {
        if (!task.isRunning) { [self error:[NSString stringWithFormat:@"Backend stopped during startup. Check %@. If port 8000 is occupied, stop the other service.", logPath]]; return; }
        NSInteger current = [self probe];
        if (current == 1) { [self openInterface]; return; }
        if (current == 2) { [task terminate]; [self error:@"Port 8000 is used by another service. Stop it, then reopen FORENXAI."]; return; }
        if (current == 4) { [task terminate]; [self error:@"An older FORENXAI backend is already running. Close it, then reopen this app to use the five-class model."]; return; }
        [NSThread sleepForTimeInterval:0.5];
    }
    if (task.isRunning) [task terminate];
    [self error:[NSString stringWithFormat:@"Backend did not become ready. Check %@, then reopen FORENXAI.", logPath]];
}
- (void)webView:(WKWebView *)webView runOpenPanelWithParameters:(WKOpenPanelParameters *)parameters initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(NSArray<NSURL *> *))completionHandler {
    NSOpenPanel *panel = [NSOpenPanel openPanel]; panel.canChooseFiles = YES; panel.canChooseDirectories = NO; panel.allowsMultipleSelection = parameters.allowsMultipleSelection;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) { completionHandler(result == NSModalResponseOK ? panel.URLs : nil); }];
}
- (void)webView:(WKWebView *)webView runJavaScriptConfirmPanelWithMessage:(NSString *)message initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(BOOL))completionHandler {
    WKSecurityOrigin *origin = frame.securityOrigin;
    if (!frame.isMainFrame || ![origin.protocol isEqualToString:@"http"] || ![origin.host isEqualToString:@"127.0.0.1"] || origin.port != 8000) { completionHandler(NO); return; }
    NSAlert *alert = [NSAlert new];
    alert.messageText = @"Confirm action";
    alert.informativeText = message;
    [alert addButtonWithTitle:@"Confirm"];
    [alert addButtonWithTitle:@"Cancel"];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response) { completionHandler(response == NSAlertFirstButtonReturn); }];
}
- (void)userContentController:(WKUserContentController *)controller didReceiveScriptMessage:(WKScriptMessage *)message {
    WKSecurityOrigin *origin = message.frameInfo.securityOrigin;
    if (!message.frameInfo.isMainFrame || ![origin.protocol isEqualToString:@"http"] || ![origin.host isEqualToString:@"127.0.0.1"] || origin.port != 8000) return;
    if ([message.name isEqualToString:@"exportReportJSON"]) {
        if (![message.body isKindOfClass:NSString.class]) return;
        NSString *json = message.body;
        NSSavePanel *panel = [NSSavePanel savePanel];
        panel.title = @"Export FORENXAI JSON Report";
        panel.nameFieldStringValue = @"FORENXAI_Report.json";
        panel.allowedFileTypes = @[@"json"];
        panel.canCreateDirectories = YES;
        [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
            if (result != NSModalResponseOK || !panel.URL) return;
            NSError *error = nil;
            if (![json writeToURL:panel.URL atomically:YES encoding:NSUTF8StringEncoding error:&error]) {
                NSAlert *alert = [NSAlert new];
                alert.messageText = @"Could not export the JSON report";
                alert.informativeText = error.localizedDescription ?: @"Please check the selected destination and try again.";
                alert.alertStyle = NSAlertStyleWarning;
                [alert beginSheetModalForWindow:self.window completionHandler:nil];
            }
        }];
        return;
    }
    if (![message.name isEqualToString:@"exportReportPDF"]) return;

    NSSavePanel *panel = [NSSavePanel savePanel];
    panel.title = @"Export FORENXAI PDF Report";
    panel.nameFieldStringValue = @"FORENXAI_Report.pdf";
    panel.allowedFileTypes = @[@"pdf"];
    panel.canCreateDirectories = YES;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
        if (result != NSModalResponseOK || !panel.URL) return;
        NSPrintInfo *info = [NSPrintInfo.sharedPrintInfo copy];
        info.jobDisposition = NSPrintSaveJob;
        info.dictionary[NSPrintJobSavingURL] = panel.URL;
        NSPrintOperation *operation = [self.webView printOperationWithPrintInfo:info];
        operation.showsPrintPanel = NO;
        operation.showsProgressPanel = YES;
        [operation runOperationModalForWindow:self.window delegate:self didRunSelector:@selector(reportPrintOperation:didRun:contextInfo:) contextInfo:NULL];
    }];
}
- (void)reportPrintOperation:(NSPrintOperation *)operation didRun:(BOOL)success contextInfo:(void *)contextInfo {
    if (success) return;
    NSAlert *alert = [NSAlert new];
    alert.messageText = @"Could not export the PDF report";
    alert.informativeText = @"Please check the selected destination and try again.";
    alert.alertStyle = NSAlertStyleWarning;
    [alert beginSheetModalForWindow:self.window completionHandler:nil];
}
- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action decisionHandler:(void (^)(WKNavigationActionPolicy))decisionHandler {
    NSURL *url = action.request.URL;
    BOOL permitted = [url.scheme isEqual:@"about"] || ([url.scheme isEqual:@"http"] && [url.host isEqual:@"127.0.0.1"] && url.port.integerValue == 8000);
    decisionHandler(permitted ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}
- (void)windowWillClose:(NSNotification *)notification { [NSApp terminate:nil]; }
- (void)applicationWillTerminate:(NSNotification *)notification {
    @synchronized (self) { self.stopping = YES; if (self.ownedBackend.isRunning) [self.ownedBackend terminate]; [self.backendLog closeFile]; }
}
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication]; AppDelegate *delegate = [AppDelegate new];
        app.delegate = delegate; [app setActivationPolicy:NSApplicationActivationPolicyRegular]; [app run];
    }
    return 0;
}
