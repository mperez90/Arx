"""El congelador de los cgroups con un árbol de mentira: el núcleo crea `cgroup.freeze` y `cgroup.kill` con cada cgroup; aquí los
crea la escritura, si el cgroup existe."""
import os


def kernel_set(path, value) -> None:
    if not os.path.isdir(os.path.dirname(path)):
        raise FileNotFoundError(2, "No such file or directory", str(path))
    with open(path, "w") as f:
        f.write(str(value))
