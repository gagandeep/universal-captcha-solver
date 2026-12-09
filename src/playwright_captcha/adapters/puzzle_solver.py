"""Adapter based on vsmutok/Puzzle-Captcha-Solver (MIT).

Provides the same edge-detection + template-matching approach for puzzle/slider
captchas (Geetest, etc.), adapted to work on in-memory bytes/images.
"""
from __future__ import annotations

from typing import Optional

import numpy as np


def _require_cv2():
    try:
        import cv2  # type: ignore
        return cv2
    except Exception as e:
        raise RuntimeError("opencv-python(-headless) is required for PuzzleSolver adapter") from e


class PuzzleCaptchaSolver:
    def __init__(self, gap_image=None, bg_image=None, gap_image_path: str | None = None, bg_image_path: str | None = None):
        self.gap_image = gap_image
        self.bg_image = bg_image
        self.gap_image_path = gap_image_path
        self.bg_image_path = bg_image_path

    def _read(self, image=None, path: str | None = None):
        cv2 = _require_cv2()
        if image is not None:
            if isinstance(image, (bytes, bytearray)):
                arr = np.frombuffer(bytes(image), np.uint8)
                img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
                return img
            return image
        if path:
            return cv2.imread(path)
        raise ValueError("image or path required")

    def remove_whitespace(self, img):
        cv2 = _require_cv2()
        if img is None:
            return img
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        coords = cv2.findNonZero((gray > 10).astype(np.uint8))
        if coords is None:
            return img
        x, y, w, h = cv2.boundingRect(coords)
        return img[y:y+h, x:x+w]

    def apply_edge_detection(self, img):
        cv2 = _require_cv2()
        grayscale_img = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
        edges = cv2.Canny(grayscale_img, 100, 200)
        return cv2.cvtColor(edges, cv2.COLOR_GRAY2RGB)

    def find_position_of_slide(self, slide_pic, background_pic) -> int:
        cv2 = _require_cv2()
        tpl_height, tpl_width = slide_pic.shape[:2]
        result = cv2.matchTemplate(background_pic, slide_pic, cv2.TM_CCOEFF_NORMED)
        _, _, _, max_loc = cv2.minMaxLoc(result)
        return int(max_loc[0])

    def discern(self) -> Optional[int]:
        gap_image = self._read(self.gap_image, self.gap_image_path)
        bg_image = self._read(self.bg_image, self.bg_image_path)
        if gap_image is None or bg_image is None:
            return None
        gap = self.remove_whitespace(gap_image)
        edge_detected_gap = self.apply_edge_detection(gap)
        edge_detected_bg = self.apply_edge_detection(bg_image)
        return self.find_position_of_slide(edge_detected_gap, edge_detected_bg)


def solve_slider_distance(background_bytes: bytes, piece_bytes: bytes) -> Optional[int]:
    """Convenience: return x offset for slider piece on background."""
    try:
        solver = PuzzleCaptchaSolver(gap_image=piece_bytes, bg_image=background_bytes)
        return solver.discern()
    except Exception:
        return None
