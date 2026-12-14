package cn.mhook.sigforge;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;

/**
 * 注入目标 APK 的载体 Provider。
 *
 * 选 Provider 而不是改 android:name（Application）：Provider 的 onCreate 早于
 * Application.onCreate、晚于 attachBaseContext，足够早；且不需要动已有 application 属性，
 * 不会和「本来就有自定义 Application / appComponentFactory」的包打架。
 *
 * 所有回调直接抛异常：Provider 是纯占位，任何 query 都不该被外部调（exported=false）。
 */
public class SigForgeProvider extends ContentProvider {

    @Override
    public boolean onCreate() {
        Context ctx = getContext();
        if (ctx != null) {
            try {
                SigForge.install(ctx);
            } catch (Throwable ignored) {
            }
        }
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}