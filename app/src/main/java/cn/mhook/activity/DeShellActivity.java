package cn.mhook.activity;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;

import cn.mhook.mhook.R;
import cn.mhook.mhook.xposed.dump.PackerDetector;
import cn.mhook.mhook.xposed.dump.SignatureStrengthAnalyzer;
import cn.mhook.mhook.xposed.dump.util.ApkStaging;
import cn.mhook.npatch.DeShellRepack;
import cn.mhook.npatch.FpaRepack;
import cn.mhook.widget.GlassToast;

/**
 * 加固强度检测（免 root）：选 APK → 加固指纹（ApkCheckPack 特征库） + 签名强度（SRPatch 分层判定）
 * → 一键转「免 root 动态分析重打包」或「签名强度检测」。
 */
public class DeShellActivity extends Activity {

    private static final int REQ_APK = 9200;
    public static final String EXTRA_APK_PATH = "apk_path";

    private TextView fileInfo, outLog, btnDetect, btnFpa;
    private ScrollView outScroll;
    private Uri apkUri;
    private String apkName = "";
    private File apkFile;
    private File lastOutput;
    private boolean busy;
    private final StringBuilder logBuf = new StringBuilder();

    private PackerDetector.Result lastPacker;
    private SignatureStrengthAnalyzer.Report lastSig;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_deshell);
        fileInfo = findViewById(R.id.file_info);
        outLog = findViewById(R.id.out_log);
        outScroll = findViewById(R.id.out_scroll);
        btnDetect = findViewById(R.id.btn_detect);
        btnFpa = findViewById(R.id.btn_fpa);

        findViewById(R.id.btn_back).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        findViewById(R.id.out_clear).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                logBuf.setLength(0);
                outLog.setText("");
            }
        });
        findViewById(R.id.btn_choose).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (busy) return;
                pickApk();
            }
        });
        btnDetect.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (busy) return;
                if (apkUri == null) {
                    GlassToast.warning(DeShellActivity.this, "请先选择 APK");
                    return;
                }
                startDetect();
            }
        });
        findViewById(R.id.btn_shell).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                goRootless();
            }
        });
        findViewById(R.id.btn_sig).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent i = new Intent(DeShellActivity.this, SignBypassActivity.class);
                if (apkFile != null && apkFile.isFile()) i.putExtra(SignBypassActivity.EXTRA_APK_PATH, apkFile.getAbsolutePath());
                startActivity(i);
            }
        });
        findViewById(R.id.btn_io).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(DeShellActivity.this, IoConfigActivity.class));
            }
        });
        findViewById(R.id.btn_pipeline).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (busy) return;
                startPipeline();
            }
        });
        btnFpa.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (busy) return;
                startFpa();
            }
        });
        findViewById(R.id.btn_install).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                installOutput();
            }
        });
        findViewById(R.id.out_copy).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyLog();
            }
        });

        String pre = getIntent().getStringExtra(EXTRA_APK_PATH);
        if (!TextUtils.isEmpty(pre)) {
            File f = new File(pre);
            if (f.isFile()) {
                apkFile = f;
                apkUri = Uri.fromFile(f);
                apkName = f.getName();
                fileInfo.setText("已选择：" + apkName + "（" + sizeText(f.length()) + "）");
                log("已选择：" + pre);
            }
        }
    }

    private void pickApk() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/vnd.android.package-archive");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                "application/vnd.android.package-archive", "application/octet-stream"});
        try {
            startActivityForResult(intent, REQ_APK);
        } catch (Throwable t) {
            try {
                Intent i2 = new Intent(Intent.ACTION_GET_CONTENT);
                i2.addCategory(Intent.CATEGORY_OPENABLE);
                i2.setType("application/vnd.android.package-archive");
                startActivityForResult(i2, REQ_APK);
            } catch (Throwable t2) {
                GlassToast.warning(this, "无法打开文件选择器");
            }
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_APK && resultCode == RESULT_OK && data != null && data.getData() != null) {
            apkUri = data.getData();
            apkFile = null;
            apkName = ApkStaging.queryName(this, apkUri);
            if (TextUtils.isEmpty(apkName)) apkName = apkUri.getLastPathSegment();
            fileInfo.setText("已选择：" + apkName);
            log("已选择：" + apkName);
        }
    }

    private void startDetect() {
        busy = true;
        btnDetect.setEnabled(false);
        log("\n==== 开始加固 / 签名强度检测 ====");
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File f = apkFile;
                    if (f == null || !f.isFile()) {
                        f = ApkStaging.stage(DeShellActivity.this, apkUri);
                        apkFile = f;
                    }
                    log("工作副本：" + f.getAbsolutePath() + "（" + sizeText(f.length()) + "）");

                    long t0 = System.currentTimeMillis();
                    PackerDetector.Result pr = PackerDetector.detectResult(DeShellActivity.this, f.getAbsolutePath());
                    lastPacker = pr;
                    log("\n---------- 加固强度 ----------");
                    log(PackerDetector.report(pr, pr != null));
                    log("耗时 " + (System.currentTimeMillis() - t0) + "ms");

                    long t1 = System.currentTimeMillis();
                    SignatureStrengthAnalyzer.Report sr =
                            SignatureStrengthAnalyzer.analyze(DeShellActivity.this, f.getAbsolutePath());
                    lastSig = sr;
                    log("\n---------- 签名强度 ----------");
                    log(SignatureStrengthAnalyzer.report(sr));
                    log("耗时 " + (System.currentTimeMillis() - t1) + "ms");

                    log("\n---------- 结论 ----------");
                    log(buildConclusion());
                    ui(new Runnable() {
                        @Override
                        public void run() {
                            GlassToast.success(DeShellActivity.this, "检测完成："
                                    + (lastPacker == null ? "未识别加固" : lastPacker.name)
                                    + " / " + (lastSig == null ? "签名未知" : lastSig.levelName()));
                        }
                    });
                } catch (Throwable t) {
                    log("检测异常：" + t);
                } finally {
                    ui(new Runnable() {
                        @Override
                        public void run() {
                            busy = false;
                            btnDetect.setEnabled(true);
                        }
                    });
                }
            }
        }, "deshell-detect").start();
    }

    private void startPipeline() {
        if (apkUri == null) {
            GlassToast.warning(this, "请先选择 APK");
            return;
        }
        busy = true;
        btnDetect.setEnabled(false);
        log("\n==== 一键脱修流水线 ====");
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File in = apkFile;
                    if (in == null || !in.isFile()) {
                        in = ApkStaging.stage(DeShellActivity.this, apkUri);
                        apkFile = in;
                    }
                    File outDir = new File(getExternalFilesDir(null), "deshell");
                    if (!outDir.exists()) outDir.mkdirs();
                    DeShellRepack.Result r = DeShellRepack.run(DeShellActivity.this, in, outDir, 3,
                            null, null, new DeShellRepack.Progress() {
                                @Override
                                public void onStep(String step, String detail) {
                                    log(step + " · " + detail);
                                }
                            });
                    log("\n" + r.report);
                    if (r.apk != null && r.apk.isFile()) {
                        log("成品：" + r.apk.getAbsolutePath());
                        lastOutput = r.apk;
                        ui(new Runnable() {
                            @Override
                            public void run() {
                                GlassToast.success(DeShellActivity.this, "重打包完成，可直接安装测试");
                            }
                        });
                    }
                } catch (Throwable t) {
                    log("流水线异常：" + t);
                } finally {
                    ui(new Runnable() {
                        @Override
                        public void run() {
                            busy = false;
                            btnDetect.setEnabled(true);
                        }
                    });
                }
            }
        }, "deshell-pipeline").start();
    }

    private void startFpa() {
        if (apkUri == null) {
            GlassToast.warning(this, "请先选择 APK");
            return;
        }
        busy = true;
        btnDetect.setEnabled(false);
        btnFpa.setEnabled(false);
        log("\n==== FPA 过签重打包 ====");
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File in = apkFile;
                    if (in == null || !in.isFile()) {
                        in = ApkStaging.stage(DeShellActivity.this, apkUri);
                        apkFile = in;
                    }
                    File outDir = new File(getExternalFilesDir(null), "fpa");
                    if (!outDir.exists()) outDir.mkdirs();
                    FpaRepack.Result r = FpaRepack.run(DeShellActivity.this, in, outDir,
                            new FpaRepack.Progress() {
                                @Override
                                public void onStep(String step, String detail) {
                                    log(step + " · " + detail);
                                }

                                @Override
                                public void onLog(String line) {
                                    log("  " + line);
                                }
                            });
                    log("");
                    log("包名：" + r.pkg);
                    log("原始证书来源：" + r.sigSource + "（" + (r.sigHex.length() / 2) + " 字节）");
                    log("产出：" + r.apk.getAbsolutePath());
                    log("体积：" + sizeText(r.size));
                    log("提示：首次安装需允许「安装未知应用」，装好后签名校验应通过原包校验逻辑。");
                    lastOutput = r.apk;
                    ui(new Runnable() {
                        @Override
                        public void run() {
                            GlassToast.success(DeShellActivity.this, "FPA 重打包完成，可点「安装成品」");
                            fileInfo.setText("已出包：" + baseName(apkName) + "_fpa.apk\n"
                                    + "目录：" + getExternalFilesDir(null) + "/fpa");
                        }
                    });
                } catch (Throwable t) {
                    log("FPA 重打包失败：" + t);
                    ui(new Runnable() {
                        @Override
                        public void run() {
                            GlassToast.error(DeShellActivity.this, "重打包失败，见日志");
                        }
                    });
                } finally {
                    ui(new Runnable() {
                        @Override
                        public void run() {
                            busy = false;
                            btnDetect.setEnabled(true);
                            btnFpa.setEnabled(true);
                        }
                    });
                }
            }
        }, "fpa-repack").start();
    }

    private void installOutput() {
        File apk = lastOutput;
        if (apk == null || !apk.isFile()) {
            GlassToast.warning(this, "还没有成品 APK，先跑一次重打包");
            return;
        }
        try {
            Uri uri = androidx.core.content.FileProvider.getUriForFile(this,
                    getPackageName() + ".fileProvider", apk);
            Intent i = new Intent(Intent.ACTION_VIEW);
            i.setDataAndType(uri, "application/vnd.android.package-archive");
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(i);
        } catch (Throwable t) {
            GlassToast.error(this, "拉起安装器失败：" + t);
        }
    }

    private void copyLog() {
        try {
            android.content.ClipboardManager cm =
                    (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(android.content.ClipData.newPlainText("mHook", logBuf.toString()));
                GlassToast.success(this, "日志已复制");
            }
        } catch (Throwable t) {
            GlassToast.error(this, "复制失败：" + t);
        }
    }

    private static String baseName(String n) {
        if (n == null) return "output";
        int i = n.lastIndexOf('.');
        return i > 0 ? n.substring(0, i) : n;
    }

    private String buildConclusion() {
        StringBuilder sb = new StringBuilder();
        if (lastPacker != null) {
            sb.append("加固：").append(lastPacker.name).append("（").append(lastPacker.genName()).append("）\n");
            sb.append("可脱性：");
            switch (lastPacker.gen) {
                case 1:
                case 2:
                    sb.append("高（整体壳，内存/沙箱 dump 可脱）\n");
                    sb.append("推荐：免 root 沙箱分析，或重打包注入动态分析模块");
                    break;
                case 3:
                    sb.append("中（函数抽取，方法体运行时解密）\n");
                    sb.append("推荐：沙箱主动加载 + eBPF 回填，或重打包后运行触发解密");
                    break;
                case 4:
                    sb.append("低（VMP / Java2C，指令已转译）\n");
                    sb.append("推荐：只做签名强度处置，脱壳需人工定位");
                    break;
                default:
                    sb.append("未知");
            }
            sb.append("\n");
        } else {
            sb.append("加固：未识别已知加固特征（可能未加固，或使用了私有壳）\n");
            sb.append("推荐：直接重打包分析，验证是否为私有壳\n");
        }
        if (lastSig != null) {
            sb.append("\n签名：" ).append(lastSig.scheme())
                    .append(" / ").append(lastSig.levelName()).append("\n");
            if (lastSig.hardcodedHash) sb.append("注意：目标含硬编码签名哈希，改包后必须替换常量，否则免 root 仍会校验失败\n");
            if (lastSig.nativeGuard) sb.append("注意：目标含 Native 完整性校验，Java 层绕过会残留崩溃点\n");
        }
        return sb.toString();
    }

    private void goRootless() {
        if (apkFile == null) {
            if (apkUri == null) {
                GlassToast.warning(this, "请先选择 APK");
                return;
            }
            try {
                apkFile = ApkStaging.stage(this, apkUri);
            } catch (Throwable t) {
                GlassToast.error(this, "读取 APK 失败：" + t);
                return;
            }
        }
        Intent i = new Intent(this, RootlessDumpActivity.class);
        i.putExtra(RootlessDumpActivity.EXTRA_APK_PATH, apkFile.getAbsolutePath());
        startActivity(i);
    }

    private void log(final String s) {
        ui(new Runnable() {
            @Override
            public void run() {
                logBuf.append(s).append("\n");
                outLog.setText(logBuf.toString());
                outScroll.post(new Runnable() {
                    @Override
                    public void run() {
                        outScroll.fullScroll(View.FOCUS_DOWN);
                    }
                });
            }
        });
    }

    private void ui(Runnable r) {
        runOnUiThread(r);
    }

    private static String sizeText(long b) {
        if (b > 1 << 20) return String.format(java.util.Locale.US, "%.1fMB", b / 1048576.0);
        if (b > 1 << 10) return (b / 1024) + "KB";
        return b + "B";
    }
}
