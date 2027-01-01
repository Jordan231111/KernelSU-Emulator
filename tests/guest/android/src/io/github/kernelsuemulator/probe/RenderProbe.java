package io.github.kernelsuemulator.probe;

import android.content.Context;
import android.opengl.GLES20;
import android.opengl.GLSurfaceView;
import javax.microedition.khronos.egl.EGLConfig;
import javax.microedition.khronos.opengles.GL10;

/** Owned continuous EGL workload for native tracing and MuMu graphics checks. */
public final class RenderProbe extends GLSurfaceView implements GLSurfaceView.Renderer {
    public volatile long frames;
    public volatile String renderer = "pending";
    public volatile int error;

    public RenderProbe(Context context) {
        super(context);
        setEGLContextClientVersion(2);
        setRenderer(this);
        setRenderMode(RENDERMODE_CONTINUOUSLY);
    }

    public void onSurfaceCreated(GL10 gl, EGLConfig config) {
        renderer = GLES20.glGetString(GLES20.GL_RENDERER);
    }

    public void onSurfaceChanged(GL10 gl, int width, int height) {
        GLES20.glViewport(0, 0, width, height);
    }

    public void onDrawFrame(GL10 gl) {
        float phase = (frames % 240) / 240.0f;
        GLES20.glClearColor(0.15f + phase * 0.3f, 0.35f, 0.65f, 1.0f);
        GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT);
        error = GLES20.glGetError();
        frames++;
    }
}
