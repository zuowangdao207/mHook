package cn.mhook.activity;

import android.app.Activity;
import android.content.pm.PackageInfo;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import java.util.List;

import cn.mhook.mhook.R;
import cn.mhook.npatch.IoKiller;
import cn.mhook.widget.GlassToast;

/**
 * IO 重定向配置页：维护「读取路径 → 原包副本」映射，供签名绕过的 IO 层与重打包流程共用。
 * <p>
 * 典型用途：目标应用读 /data/app/<pkg>/base.apk 或自身 files/base.apk 做签名自校验时，
 * 把这些路径重定向到带正版签名的原包副本，读取结果即正版签名。
 */
public class IoConfigActivity extends Activity {

    private TextView listView;
    private EditText srcInput, dstInput;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_io_config);
        listView = findViewById(R.id.io_list);
        srcInput = findViewById(R.id.io_src);
        dstInput = findViewById(R.id.io_dst);
        ((TextView) findViewById(R.id.page_title)).setText("IO 重定向配置");

        findViewById(R.id.btn_back).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        findViewById(R.id.btn_add).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                addRule();
            }
        });
        findViewById(R.id.btn_auto).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                autoFill();
            }
        });
        findViewById(R.id.btn_clear).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                IoKiller.save(IoConfigActivity.this, new java.util.ArrayList<IoKiller.Entry>());
                refresh();
                GlassToast.info(IoConfigActivity.this, "配置已清空");
            }
        });

        String src = getIntent().getStringExtra("io_src");
        String dst = getIntent().getStringExtra("io_dst");
        if (!TextUtils.isEmpty(src)) srcInput.setText(src);
        if (!TextUtils.isEmpty(dst)) dstInput.setText(dst);
        refresh();
    }

    private void addRule() {
        String src = srcInput.getText() == null ? "" : srcInput.getText().toString().trim();
        String dst = dstInput.getText() == null ? "" : dstInput.getText().toString().trim();
        if (src.length() == 0 || dst.length() == 0) {
            GlassToast.warning(this, "源路径与目标路径都要填");
            return;
        }
        List<IoKiller.Entry> plan = IoKiller.load(this);
        for (IoKiller.Entry e : plan) {
            if (e.source != null && e.source.equals(src)) {
                e.target = dst;
                IoKiller.save(this, plan);
                refresh();
                GlassToast.success(this, "已更新同名规则");
                return;
            }
        }
        plan.add(new IoKiller.Entry(src, dst));
        IoKiller.save(this, plan);
        refresh();
        GlassToast.success(this, "已添加规则");
    }

    private void autoFill() {
        String pkg = "";
        String base = "";
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            pkg = pi.packageName;
            base = pi.applicationInfo.publicSourceDir;
        } catch (Throwable ignored) {
        }
        if (TextUtils.isEmpty(pkg)) {
            GlassToast.warning(this, "取不到自身包信息");
            return;
        }
        // 目标应用常见自校验路径 → 原包副本（副本路径由重打包阶段决定，这里给约定位置）
        String backup = "/data/data/" + pkg + "/files/origin.apk";
        List<IoKiller.Entry> plan = IoKiller.buildPlan(pkg, base, backup);
        IoKiller.save(this, plan);
        refresh();
        GlassToast.success(this, "已按本机包信息生成 " + plan.size() + " 条规则");
    }

    private void refresh() {
        List<IoKiller.Entry> plan = IoKiller.load(this);
        if (plan.isEmpty()) {
            listView.setText("暂无规则。点「按本机自动生成」可先填一组模板，再按目标应用实际路径修改。");
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("共 ").append(plan.size()).append(" 条规则：\n\n");
        for (int i = 0; i < plan.size(); i++) {
            IoKiller.Entry e = plan.get(i);
            sb.append(i + 1).append(". ").append(e.source).append('\n');
            sb.append("   → ").append(e.target).append("\n");
        }
        sb.append("\n导出：重打包时自动写入 assets/mhook/io_redirect.cfg");
        listView.setText(sb.toString());
    }
}
