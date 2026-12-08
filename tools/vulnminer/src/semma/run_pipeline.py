"""Ejecuta las cinco fases SEMMA desde la raíz del proyecto."""

from src.semma.assess import run_assess_phase
from src.semma.explore import run_explore_phase
from src.semma.model import run_model_phase
from src.semma.modify import run_modify_phase
from src.semma.sample import run_sample_phase


def main() -> None:
    run_sample_phase()
    run_explore_phase()
    run_modify_phase()
    run_model_phase()
    run_assess_phase()


if __name__ == "__main__":
    main()
