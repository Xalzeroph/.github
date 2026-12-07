"""Independent, explicitly requested local Git object backup."""

from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
from urllib.parse import quote
import inventory as g


def bundle_command(args):
    output = Path(args.output).expanduser().resolve()
    if output.exists():
        raise FileExistsError(output)
    repos = g.repositories(args.owner, public_only=True, target=args.repository)
    if len(repos) != 1 or repos[0]["name"] == g.CONTROL_PLANE:
        raise ValueError("Select one owned public project repository")
    repo = repos[0]
    owner, name = repo["full_name"].split("/", 1)
    url = f"https://github.com/{quote(owner, safe='')}/{quote(name, safe='')}.git"
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="fleet-bundle-", dir=output.parent) as work:
        mirror = Path(work) / "mirror.git"
        bundle = Path(work) / "objects.bundle"
        subprocess.run(["git", "clone", "--mirror", "--", url, str(mirror)], check=True)
        subprocess.run(["git", "-C", str(mirror), "bundle", "create", str(bundle), "--all"], check=True)
        subprocess.run(["git", "-C", str(mirror), "bundle", "verify", str(bundle)], check=True)
        # Destination is local and explicitly supplied. No remote push or deletion.
        with output.open("xb") as dest, bundle.open("rb") as source:
            import shutil
            shutil.copyfileobj(source, dest)
    print(f"Git object bundle: {output}")
    print("Restore into a new directory using git clone --mirror <bundle> <new-directory>.")
    print("Git objects and refs only: LFS objects, Issues, Actions data and repository settings are not included.")
