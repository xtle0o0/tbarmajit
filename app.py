from flask import Flask, request, render_template, send_file
import subprocess
import tempfile
import os
import io
import resource

app = Flask(__name__)
app.secret_key = "tbarmajit_sec_key"

COMPILE_TIMEOUT = 5
RUN_TIMEOUT = 2
MAX_STDIO = 1 << 20


def _compiler_path():
    compiler_path = "/app/tbarmajit"
    if not os.path.exists(compiler_path):
        compiler_path = "./target/release/tbarmajit"
    return compiler_path


def _limit_child():
    memory_cap = 256 * 1024 * 1024
    file_cap = 2 * 1024 * 1024

    resource.setrlimit(resource.RLIMIT_CPU, (RUN_TIMEOUT, RUN_TIMEOUT))
    resource.setrlimit(resource.RLIMIT_AS, (memory_cap, memory_cap))
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_cap, file_cap))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_NPROC, (32, 32))


def _decode_output(data):
    text = data[:MAX_STDIO].decode("utf-8", "replace")
    if len(data) > MAX_STDIO:
        text += "\n[output truncated]"
    return text


def _run_compiled_binary(binary_path, workdir):
    # Keep the child environment deliberately small.
    result = subprocess.run(
        [binary_path],
        cwd=workdir,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=RUN_TIMEOUT,
        env={"LANG": "C.UTF-8"},
        preexec_fn=_limit_child,
    )
    return {
        "stdout": _decode_output(result.stdout),
        "stderr": _decode_output(result.stderr),
        "returncode": result.returncode,
    }

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        code = request.form.get("code", "")
        target = request.form.get("target", "elf")
        action = request.form.get("action", "download")
        if target not in ["elf", "pe"]:
            target = "elf"
        if action not in ["download", "run"]:
            action = "download"
            
        with tempfile.TemporaryDirectory() as temp_dir:
            source_path = os.path.join(temp_dir, "source.tmaz")
            with open(source_path, "w") as f:
                f.write(code)
                
            out_ext = ".exe" if target == "pe" else ""
            out_path = os.path.join(temp_dir, f"out{out_ext}")
            
            compiler_path = _compiler_path()
                
            try:
                result = subprocess.run(
                    [compiler_path, "-t", target, "-o", out_path, source_path],
                    capture_output=True,
                    text=True,
                    timeout=COMPILE_TIMEOUT
                )
                
                if result.returncode == 0 and os.path.exists(out_path):
                    if action == "run":
                        if target != "elf":
                            return render_template(
                                "index.html",
                                code=code,
                                target=target,
                                error="Remote execution is only available for Linux (ELF) output.",
                            )

                        run_result = _run_compiled_binary(out_path, temp_dir)
                        return render_template(
                            "index.html",
                            code=code,
                            target=target,
                            stdout=run_result["stdout"],
                            stderr=run_result["stderr"],
                            exit_code=run_result["returncode"],
                        )

                    with open(out_path, "rb") as f:
                        file_data = f.read()
                    
                    return send_file(
                        io.BytesIO(file_data),
                        as_attachment=True,
                        download_name=f"compiled_binary{out_ext}",
                        mimetype="application/octet-stream"
                    )
                else:
                    return render_template("index.html", code=code, target=target, error=result.stderr)
            except subprocess.TimeoutExpired:
                return render_template("index.html", code=code, target=target, error="Compilation timed out.")
            except Exception as e:
                return render_template("index.html", code=code, target=target, error=str(e))
                
    return render_template("index.html", target="elf")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=1337)
